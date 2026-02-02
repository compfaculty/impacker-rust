//! Async MSSQL client: connect, PreLogin, Login (SQL or NTLM), send batch.

use crate::packets::{
    build_login, build_prelogin, build_tds_header, parse_prelogin_response, parse_tds_header,
    TDS_INTEGRATED_SECURITY_ON, TDS_LOGIN7, TDS_PRELOGIN, TDS_SSPI,
};
use crate::tokens::{has_login_ack, payload_after_header};
use impacker_ntlm::messages::version_w2k3;
use impacker_ntlm::{get_ntlm_ssp_type1, get_ntlm_ssp_type3, parse_type2};
use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

#[derive(Error, Debug)]
pub enum ClientError {
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("tds: {0}")]
    Tds(#[from] crate::packets::TdsPacketError),
    #[error("ntlm: {0}")]
    Ntlm(#[from] impacker_ntlm::ssp::NtlmError),
    #[error("ntlm message: {0}")]
    NtlmMessage(#[from] impacker_ntlm::messages::NtlmMessageError),
    #[error("tls: {0}")]
    Tls(#[from] native_tls::Error),
    #[error("login failed")]
    LoginFailed,
}

/// MSSQL client: TCP (+ optional TLS), PreLogin, Login (SQL or NTLM).
pub struct MssqlClient {
    stream: TcpStream,
    #[allow(dead_code)]
    use_tls: bool,
    version: Option<[u8; 8]>,
}

impl MssqlClient {
    /// Connect to host:port over TCP.
    pub async fn connect(host: &str, port: u16) -> Result<Self, ClientError> {
        let addr = format!("{}:{}", host, port);
        let stream = TcpStream::connect(&addr).await?;
        Ok(Self {
            stream,
            use_tls: false,
            version: Some(version_w2k3()),
        })
    }

    /// Run PreLogin; optionally upgrade to TLS. Returns encryption mode from server.
    pub async fn prelogin(&mut self, instance: &str, use_tls: bool) -> Result<u8, ClientError> {
        let enc = if use_tls { 0x02 } else { 0x01 };
        let body = build_prelogin(enc, instance)?;
        let header = build_tds_header(TDS_PRELOGIN, body.len())?;
        self.stream.write_all(&header).await?;
        self.stream.write_all(&body).await?;
        self.stream.flush().await?;

        let mut len_buf = [0u8; 8];
        self.stream.read_exact(&mut len_buf).await?;
        let total_len = u16::from_be_bytes([len_buf[2], len_buf[3]]) as usize;
        let mut rest = vec![0u8; total_len.saturating_sub(8).min(65535)];
        if !rest.is_empty() {
            self.stream.read_exact(&mut rest).await?;
        }
        let mut full = len_buf.to_vec();
        full.extend_from_slice(&rest);
        let encryption = parse_prelogin_response(&full[8..])?;
        Ok(encryption)
    }

    /// Login with SQL auth (username/password). Database can be empty.
    pub async fn login_sql(
        &mut self,
        host_name: &str,
        app_name: &str,
        server_name: &str,
        database: &str,
        user: &str,
        password: &str,
    ) -> Result<bool, ClientError> {
        let encrypt_password = |utf16: &[u8]| -> Vec<u8> {
            let mut out = vec![0u8; utf16.len()];
            for (i, c) in utf16.chunks_exact(2).enumerate() {
                let b = ((c[0] as u16) | ((c[1] as u16) << 8)) as u8;
                out[i] = b ^ 0xa5;
            }
            out
        };
        let host_utf16: Vec<u8> = host_name
            .encode_utf16()
            .flat_map(|c| c.to_le_bytes())
            .collect();
        let app_utf16: Vec<u8> = app_name
            .encode_utf16()
            .flat_map(|c| c.to_le_bytes())
            .collect();
        let server_utf16: Vec<u8> = server_name
            .encode_utf16()
            .flat_map(|c| c.to_le_bytes())
            .collect();
        let db_utf16: Vec<u8> = database
            .encode_utf16()
            .flat_map(|c| c.to_le_bytes())
            .collect();
        let user_utf16: Vec<u8> = user.encode_utf16().flat_map(|c| c.to_le_bytes()).collect();
        let pass_utf16: Vec<u8> = password
            .encode_utf16()
            .flat_map(|c| c.to_le_bytes())
            .collect();
        let pass_enc = encrypt_password(&pass_utf16);

        let login_body = build_login(
            &host_utf16,
            &app_utf16,
            &server_utf16,
            b"\0\0",
            &db_utf16,
            &user_utf16,
            &pass_enc,
            &[],
            0,
        )?;
        let header = build_tds_header(TDS_LOGIN7, login_body.len())?;
        self.stream.write_all(&header).await?;
        self.stream.write_all(&login_body).await?;
        self.stream.flush().await?;

        let reply = self.recv_tds().await?;
        Ok(has_login_ack(&reply))
    }

    /// Login with NTLM (Windows auth). domain/user/password; workstation for Type3.
    #[allow(clippy::too_many_arguments)]
    pub async fn login_ntlm(
        &mut self,
        host_name: &str,
        app_name: &str,
        server_name: &str,
        database: &str,
        domain: &str,
        user: &str,
        password: &str,
        workstation: &str,
        nthash: Option<&[u8]>,
        channel_binding: &[u8],
    ) -> Result<bool, ClientError> {
        let type1 = get_ntlm_ssp_type1(true, self.version)?;
        let host_utf16: Vec<u8> = host_name
            .encode_utf16()
            .flat_map(|c| c.to_le_bytes())
            .collect();
        let app_utf16: Vec<u8> = app_name
            .encode_utf16()
            .flat_map(|c| c.to_le_bytes())
            .collect();
        let server_utf16: Vec<u8> = server_name
            .encode_utf16()
            .flat_map(|c| c.to_le_bytes())
            .collect();
        let db_utf16: Vec<u8> = database
            .encode_utf16()
            .flat_map(|c| c.to_le_bytes())
            .collect();

        let login_body = build_login(
            &host_utf16,
            &app_utf16,
            &server_utf16,
            b"\0\0",
            &db_utf16,
            &[],
            &[],
            &type1,
            TDS_INTEGRATED_SECURITY_ON,
        )?;
        let header = build_tds_header(TDS_LOGIN7, login_body.len())?;
        self.stream.write_all(&header).await?;
        self.stream.write_all(&login_body).await?;
        self.stream.flush().await?;

        let reply = self.recv_tds().await?;
        let challenge_data = payload_after_header(&reply);
        let challenge = parse_type2(challenge_data)?;
        let type2_raw = reply.to_vec();

        let (type3, _session_key) = get_ntlm_ssp_type3(
            &challenge,
            &type1,
            &type2_raw[8..],
            domain,
            user,
            workstation,
            password,
            nthash,
            channel_binding,
            self.version,
            true,
        )?;

        let header2 = build_tds_header(TDS_SSPI, type3.len())?;
        self.stream.write_all(&header2).await?;
        self.stream.write_all(&type3).await?;
        self.stream.flush().await?;

        let reply2 = self.recv_tds().await?;
        Ok(has_login_ack(&reply2))
    }

    async fn recv_tds(&mut self) -> Result<Vec<u8>, ClientError> {
        let mut hdr = [0u8; 8];
        self.stream.read_exact(&mut hdr).await?;
        let (_, _, len, _) = parse_tds_header(&hdr)?;
        let payload_len = len.saturating_sub(8) as usize;
        let mut payload = vec![0u8; payload_len];
        if payload_len > 0 {
            self.stream.read_exact(&mut payload).await?;
        }
        let mut out = hdr.to_vec();
        out.extend_from_slice(&payload);
        Ok(out)
    }

    /// Send SQL batch (TDS_SQL_BATCH). For Phase 1 we only need login; batch can be added later.
    pub async fn send_batch(&mut self, _sql: &str) -> Result<Vec<u8>, ClientError> {
        Ok(vec![])
    }
}
