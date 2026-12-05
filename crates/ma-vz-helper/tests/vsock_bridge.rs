use std::collections::BTreeMap;

use ma_proto::{
    ConsultRequest, ConsultResponse, GuestControlMsg, HostControlMsg, LogFrame, LogStreamKind,
    MAX_CONSULT_FRAME_LEN, MAX_CONTROL_FRAME_LEN, MAX_LOG_FRAME_LEN, MAX_TRANSFER_FRAME_LEN,
    PORT_CONSULT, PORT_CONTROL, PORT_EGRESS_PROXY, PORT_LOGS, PORT_TRANSFER, PROTOCOL_VERSION,
    TransferMsg, WorkspaceMode, read_frame_limited_async, write_frame_limited_async,
};
use ma_vz_helper::vsock_bridge::VsockBridgeRouter;
use ma_vz_helper::{ALL_VSOCK_PORTS, VsockEndpoint};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

async fn verify_port_5001_control(router: &VsockBridgeRouter, host_listener: TcpListener) {
    let (mut guest_side, bridge_side) = tokio::io::duplex(4096);
    let r = router.clone();
    let bridge_task =
        tokio::spawn(async move { r.bridge_guest_stream(PORT_CONTROL, bridge_side).await });
    let host_task = tokio::spawn(async move {
        let (mut host_stream, _) = host_listener.accept().await.unwrap();
        let ready: GuestControlMsg =
            read_frame_limited_async(&mut host_stream, MAX_CONTROL_FRAME_LEN)
                .await
                .unwrap();
        assert_eq!(
            ready,
            GuestControlMsg::Ready {
                protocol_version: PROTOCOL_VERSION,
                uptime_ms: 42,
            }
        );
        write_frame_limited_async(
            &mut host_stream,
            &HostControlMsg::Prepare {
                workspace_mode: WorkspaceMode::ReadOnly,
                egress_enabled: true,
                proxy_ca_pem: None,
                agent_uid: 1000,
                agent_gid: 1000,
            },
            MAX_CONTROL_FRAME_LEN,
        )
        .await
        .unwrap();
        let prepared: GuestControlMsg =
            read_frame_limited_async(&mut host_stream, MAX_CONTROL_FRAME_LEN)
                .await
                .unwrap();
        assert_eq!(
            prepared,
            GuestControlMsg::Prepared {
                proxy_port: Some(18080),
            }
        );
    });

    write_frame_limited_async(
        &mut guest_side,
        &GuestControlMsg::Ready {
            protocol_version: PROTOCOL_VERSION,
            uptime_ms: 42,
        },
        MAX_CONTROL_FRAME_LEN,
    )
    .await
    .unwrap();
    let prepare: HostControlMsg = read_frame_limited_async(&mut guest_side, MAX_CONTROL_FRAME_LEN)
        .await
        .unwrap();
    assert!(matches!(prepare, HostControlMsg::Prepare { .. }));
    write_frame_limited_async(
        &mut guest_side,
        &GuestControlMsg::Prepared {
            proxy_port: Some(18080),
        },
        MAX_CONTROL_FRAME_LEN,
    )
    .await
    .unwrap();
    drop(guest_side);

    host_task.await.unwrap();
    let (g2h, h2g) = bridge_task.await.unwrap().unwrap();
    assert!(g2h > 0 && h2g > 0);
}

async fn verify_port_5002_egress(router: &VsockBridgeRouter, host_listener: TcpListener) {
    let (mut guest_side, bridge_side) = tokio::io::duplex(4096);
    let r = router.clone();
    let bridge_task =
        tokio::spawn(async move { r.bridge_guest_stream(PORT_EGRESS_PROXY, bridge_side).await });
    let host_task = tokio::spawn(async move {
        let (mut host_stream, _) = host_listener.accept().await.unwrap();
        let mut req = [0_u8; 39];
        host_stream.read_exact(&mut req).await.unwrap();
        assert_eq!(&req, b"CONNECT api.anthropic.com:443 HTTP/1.1\r");
        host_stream
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await
            .unwrap();
        host_stream.shutdown().await.unwrap();
    });

    guest_side
        .write_all(b"CONNECT api.anthropic.com:443 HTTP/1.1\r")
        .await
        .unwrap();
    let mut resp = Vec::new();
    guest_side.read_to_end(&mut resp).await.unwrap();
    assert_eq!(resp, b"HTTP/1.1 200 Connection Established\r\n\r\n");
    drop(guest_side);

    host_task.await.unwrap();
    bridge_task.await.unwrap().unwrap();
}

async fn verify_port_5003_consult(router: &VsockBridgeRouter, host_listener: TcpListener) {
    let (mut guest_side, bridge_side) = tokio::io::duplex(4096);
    let r = router.clone();
    let bridge_task =
        tokio::spawn(async move { r.bridge_guest_stream(PORT_CONSULT, bridge_side).await });
    let host_task = tokio::spawn(async move {
        let (mut host_stream, _) = host_listener.accept().await.unwrap();
        let req: ConsultRequest = read_frame_limited_async(&mut host_stream, MAX_CONSULT_FRAME_LEN)
            .await
            .unwrap();
        assert_eq!(req, ConsultRequest::ListTargets);
        write_frame_limited_async(
            &mut host_stream,
            &ConsultResponse::Targets { targets: vec![] },
            MAX_CONSULT_FRAME_LEN,
        )
        .await
        .unwrap();
    });

    write_frame_limited_async(
        &mut guest_side,
        &ConsultRequest::ListTargets,
        MAX_CONSULT_FRAME_LEN,
    )
    .await
    .unwrap();
    let resp: ConsultResponse = read_frame_limited_async(&mut guest_side, MAX_CONSULT_FRAME_LEN)
        .await
        .unwrap();
    assert_eq!(resp, ConsultResponse::Targets { targets: vec![] });
    drop(guest_side);

    host_task.await.unwrap();
    bridge_task.await.unwrap().unwrap();
}

async fn verify_port_5004_logs(router: &VsockBridgeRouter, host_listener: TcpListener) {
    let (mut guest_side, bridge_side) = tokio::io::duplex(4096);
    let r = router.clone();
    let bridge_task =
        tokio::spawn(async move { r.bridge_guest_stream(PORT_LOGS, bridge_side).await });
    let host_task = tokio::spawn(async move {
        let (mut host_stream, _) = host_listener.accept().await.unwrap();
        let frame: LogFrame = read_frame_limited_async(&mut host_stream, MAX_LOG_FRAME_LEN)
            .await
            .unwrap();
        assert_eq!(frame.stream, LogStreamKind::Stdout);
        assert_eq!(frame.data, b"hello from vz guest\n");
    });

    write_frame_limited_async(
        &mut guest_side,
        &LogFrame {
            stream: LogStreamKind::Stdout,
            seq: 1,
            ts_ms: 1000,
            data: b"hello from vz guest\n".to_vec(),
        },
        MAX_LOG_FRAME_LEN,
    )
    .await
    .unwrap();
    drop(guest_side);

    host_task.await.unwrap();
    bridge_task.await.unwrap().unwrap();
}

async fn verify_port_5005_transfer(router: &VsockBridgeRouter, host_listener: TcpListener) {
    let (mut guest_side, bridge_side) = tokio::io::duplex(4096);
    let r = router.clone();
    let bridge_task =
        tokio::spawn(async move { r.bridge_guest_stream(PORT_TRANSFER, bridge_side).await });
    let host_task = tokio::spawn(async move {
        let (mut host_stream, _) = host_listener.accept().await.unwrap();
        let msg: TransferMsg = read_frame_limited_async(&mut host_stream, MAX_TRANSFER_FRAME_LEN)
            .await
            .unwrap();
        assert_eq!(
            msg,
            TransferMsg::TransferDone {
                file_count: 1,
                total_bytes: 128,
            }
        );
    });

    write_frame_limited_async(
        &mut guest_side,
        &TransferMsg::TransferDone {
            file_count: 1,
            total_bytes: 128,
        },
        MAX_TRANSFER_FRAME_LEN,
    )
    .await
    .unwrap();
    drop(guest_side);

    host_task.await.unwrap();
    bridge_task.await.unwrap().unwrap();
}

#[tokio::test]
async fn vsock_bridge_routes_all_five_ports_with_exact_cbor_and_raw_egress_parity() {
    let mut listeners = BTreeMap::new();
    let mut endpoints = BTreeMap::new();
    for port in ALL_VSOCK_PORTS {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        listeners.insert(port, listener);
        endpoints.insert(port, VsockEndpoint::TcpLoopback { addr });
    }

    let router = VsockBridgeRouter::new(endpoints).unwrap();

    // Unauthorized ports must be rejected immediately.
    let (_g_bad, bad_bridge_end) = tokio::io::duplex(64);
    let err = router
        .bridge_guest_stream(5006, bad_bridge_end)
        .await
        .unwrap_err();
    assert!(err.is_bridge());

    verify_port_5001_control(&router, listeners.remove(&PORT_CONTROL).unwrap()).await;
    verify_port_5002_egress(&router, listeners.remove(&PORT_EGRESS_PROXY).unwrap()).await;
    verify_port_5003_consult(&router, listeners.remove(&PORT_CONSULT).unwrap()).await;
    verify_port_5004_logs(&router, listeners.remove(&PORT_LOGS).unwrap()).await;
    verify_port_5005_transfer(&router, listeners.remove(&PORT_TRANSFER).unwrap()).await;

    let stats = router.all_stats();
    assert_eq!(stats.len(), 5);
    for port in ALL_VSOCK_PORTS {
        let port_stat = stats.get(&port).unwrap();
        assert_eq!(port_stat.total_connections, 1);
        assert_eq!(port_stat.active_connections, 0);
        assert!(port_stat.bytes_guest_to_host > 0);
    }
}
