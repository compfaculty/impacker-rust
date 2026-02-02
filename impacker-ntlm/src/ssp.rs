//! NTLM SSP: Type1/Type3 builders, NTLMv2 response, MIC for CBT.

use crate::messages::{
    build_type1, build_type3, default_type1_flags, NtlmChallenge, NTLMSSP_NEGOTIATE_128,
    NTLMSSP_NEGOTIATE_56, NTLMSSP_NEGOTIATE_EXTENDED_SESSIONSECURITY, NTLMSSP_NEGOTIATE_KEY_EXCH,
    NTLMSSP_NEGOTIATE_SEAL, NTLMSSP_NEGOTIATE_SIGN, NTLMSSP_NEGOTIATE_UNICODE,
    NTLMSSP_NEGOTIATE_VERSION,
};
use impacker_crypto::{hmac_md5, md4, rc4_apply};
use thiserror::Error;

#[derive(Error, Debug)]
pub enum NtlmError {
    #[error("crypto: {0}")]
    Crypto(#[from] impacker_crypto::CryptoError),
    #[error("message: {0}")]
    Message(#[from] crate::messages::NtlmMessageError),
}

/// NTOWFv2: NTLMv2 password-derived key. If nthash provided use it, else MD4(UTF-16LE(password)); then HMAC-MD5(that, user.upper().utf16le + domain.utf16le).
fn ntowfv2(
    user: &str,
    password: &str,
    domain: &str,
    nthash: Option<&[u8]>,
) -> Result<[u8; 16], NtlmError> {
    let key = if let Some(nh) = nthash {
        if nh.len() >= 16 {
            let mut k = [0u8; 16];
            k.copy_from_slice(&nh[..16]);
            k
        } else {
            let utf16: Vec<u8> = password
                .encode_utf16()
                .flat_map(|c| c.to_le_bytes())
                .collect();
            md4(&utf16)
        }
    } else {
        let utf16: Vec<u8> = password
            .encode_utf16()
            .flat_map(|c| c.to_le_bytes())
            .collect();
        md4(&utf16)
    };
    let mut blob = user
        .to_uppercase()
        .encode_utf16()
        .flat_map(|c| c.to_le_bytes())
        .collect::<Vec<_>>();
    blob.extend(domain.encode_utf16().flat_map(|c| c.to_le_bytes()));
    let out = hmac_md5(&key, &blob)?;
    Ok(out)
}

/// Compute NTLMv2 response: nt_response, lm_response, session_base_key.
/// server_name = target_info from Type2; channel_binding_value = CBT (e.g. tls-unique) if used.
#[allow(clippy::too_many_arguments)]
#[allow(clippy::type_complexity)]
pub fn compute_ntlmv2_response(
    server_challenge: &[u8],
    client_challenge: &[u8],
    target_info: &[u8],
    domain: &str,
    user: &str,
    password: &str,
    nthash: Option<&[u8]>,
    channel_binding_value: &[u8],
) -> Result<(Vec<u8>, Vec<u8>, [u8; 16]), NtlmError> {
    let response_key_nt = ntowfv2(user, password, domain, nthash)?;
    let mut server_name = target_info.to_vec();
    if !channel_binding_value.is_empty() {
        inject_channel_binding(&mut server_name, channel_binding_value);
    }
    let a_time = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| (11644473600 + d.as_secs()) * 10_000_000)
        .unwrap_or(0);
    let a_time_bytes = a_time.to_le_bytes();

    let mut temp = Vec::with_capacity(1 + 1 + 2 + 4 + 8 + 8 + 4 + server_name.len());
    temp.push(1u8);
    temp.push(1u8);
    temp.extend_from_slice(&[0u8; 2]);
    temp.extend_from_slice(&[0u8; 4]);
    temp.extend_from_slice(&a_time_bytes);
    temp.extend_from_slice(client_challenge);
    temp.extend_from_slice(&[0u8; 4]);
    temp.extend_from_slice(&server_name);

    let mut nt_proof_input = server_challenge.to_vec();
    nt_proof_input.extend_from_slice(&temp);
    let nt_proof_str = hmac_md5(&response_key_nt, &nt_proof_input)?;

    let mut nt_response = nt_proof_str.to_vec();
    nt_response.extend_from_slice(&temp);

    let mut lm_input = server_challenge.to_vec();
    lm_input.extend_from_slice(client_challenge);
    let lm_hmac = hmac_md5(&response_key_nt, &lm_input)?;
    let mut lm_response = lm_hmac.to_vec();
    lm_response.extend_from_slice(client_challenge);

    let session_base_key = hmac_md5(&response_key_nt, &nt_proof_str)?;

    if user.is_empty() && password.is_empty() && nthash.is_none() {
        return Ok((vec![], vec![], [0u8; 16]));
    }
    Ok((nt_response, lm_response, session_base_key))
}

fn inject_channel_binding(av_pairs: &mut Vec<u8>, cbt: &[u8]) {
    const NTLMSSP_AV_CHANNEL_BINDINGS: u16 = 0x0a;
    const NTLMSSP_AV_EOL: u16 = 0;
    let mut i = 0;
    while i + 4 <= av_pairs.len() {
        let atype = u16::from_le_bytes([av_pairs[i], av_pairs[i + 1]]);
        let alen = u16::from_le_bytes([av_pairs[i + 2], av_pairs[i + 3]]) as usize;
        if atype == NTLMSSP_AV_EOL {
            let mut new_pair = Vec::new();
            new_pair.extend_from_slice(&NTLMSSP_AV_CHANNEL_BINDINGS.to_le_bytes());
            new_pair.extend_from_slice(&(cbt.len() as u16).to_le_bytes());
            new_pair.extend_from_slice(cbt);
            av_pairs.splice(i..i + 4, new_pair);
            av_pairs.extend_from_slice(&NTLMSSP_AV_EOL.to_le_bytes());
            av_pairs.extend_from_slice(&0u16.to_le_bytes());
            return;
        }
        i += 4 + alen;
    }
    av_pairs.extend_from_slice(&NTLMSSP_AV_CHANNEL_BINDINGS.to_le_bytes());
    av_pairs.extend_from_slice(&(cbt.len() as u16).to_le_bytes());
    av_pairs.extend_from_slice(cbt);
    av_pairs.extend_from_slice(&NTLMSSP_AV_EOL.to_le_bytes());
    av_pairs.extend_from_slice(&0u16.to_le_bytes());
}

/// Key exchange key: if KEY_EXCH, KXKEY(flags, sessionBaseKey, lmResponse, serverChallenge, ...); else sessionBaseKey.
/// Simplified: for KEY_EXCH we use HMAC-MD5(sessionBaseKey, serverChallenge + lmResponse[:8]) per MS-NLMP.
fn key_exchange_key(
    flags: u32,
    session_base_key: &[u8; 16],
    lm_response: &[u8],
    server_challenge: &[u8],
) -> [u8; 16] {
    if (flags & NTLMSSP_NEGOTIATE_KEY_EXCH) == 0 {
        return *session_base_key;
    }
    let mut input = server_challenge.to_vec();
    input.extend_from_slice(&lm_response[..8.min(lm_response.len())]);
    hmac_md5(session_base_key, &input).unwrap_or(*session_base_key)
}

/// Encrypt session key with key exchange key (RC4).
pub fn encrypt_session_key(
    key_exchange_key: &[u8; 16],
    session_key: &[u8],
) -> Result<Vec<u8>, NtlmError> {
    let mut out = session_key.to_vec();
    rc4_apply(key_exchange_key, &mut out)?;
    Ok(out)
}

/// MIC = HMAC-MD5(session_base_key, type1_raw || type2_raw || type3_raw_with_zero_mic).
pub fn compute_mic(
    session_base_key: &[u8; 16],
    type1: &[u8],
    type2: &[u8],
    type3_with_zero_mic: &[u8],
) -> Result<[u8; 16], NtlmError> {
    let mut input = Vec::new();
    input.extend_from_slice(type1);
    input.extend_from_slice(type2);
    input.extend_from_slice(type3_with_zero_mic);
    Ok(hmac_md5(session_base_key, &input)?)
}

/// Build Type1 message (Negotiate). use_ntlmv2=true, optional version.
pub fn get_ntlm_ssp_type1(
    use_ntlmv2: bool,
    version: Option<[u8; 8]>,
) -> Result<Vec<u8>, NtlmError> {
    let flags = default_type1_flags(use_ntlmv2);
    let mut f = flags;
    if version.is_some() {
        f |= NTLMSSP_NEGOTIATE_VERSION;
    }
    Ok(build_type1(f, version)?)
}

/// Build Type3 (Authenticate) with NTLMv2 and optional MIC. domain/user/host in UTF-16LE.
/// type1_raw and type2_raw are the raw bytes of Type1 and Type2 messages (for MIC computation).
#[allow(clippy::too_many_arguments)]
pub fn get_ntlm_ssp_type3(
    challenge: &NtlmChallenge,
    type1_raw: &[u8],
    type2_raw: &[u8],
    domain: &str,
    user: &str,
    workstation: &str,
    password: &str,
    nthash: Option<&[u8]>,
    channel_binding_value: &[u8],
    version: Option<[u8; 8]>,
    compute_mic_flag: bool,
) -> Result<(Vec<u8>, [u8; 16]), NtlmError> {
    let mut client_challenge = [0u8; 8];
    getrandom::getrandom(&mut client_challenge)
        .map_err(|_| impacker_crypto::CryptoError::InvalidKeyLength("rand".into()))?;

    let (nt_response, lm_response, session_base_key) = compute_ntlmv2_response(
        &challenge.server_challenge,
        &client_challenge,
        &challenge.target_info,
        domain,
        user,
        password,
        nthash,
        channel_binding_value,
    )?;

    let kek = key_exchange_key(
        challenge.flags,
        &session_base_key,
        &lm_response,
        &challenge.server_challenge,
    );

    let response_flags = challenge.flags
        & (NTLMSSP_NEGOTIATE_UNICODE
            | NTLMSSP_NEGOTIATE_EXTENDED_SESSIONSECURITY
            | NTLMSSP_NEGOTIATE_128
            | NTLMSSP_NEGOTIATE_56
            | NTLMSSP_NEGOTIATE_KEY_EXCH
            | NTLMSSP_NEGOTIATE_SEAL
            | NTLMSSP_NEGOTIATE_SIGN
            | NTLMSSP_NEGOTIATE_VERSION);

    let (exported_session_key_enc, client_session_key) =
        if (challenge.flags & NTLMSSP_NEGOTIATE_KEY_EXCH) != 0 {
            let mut rand_sk = [0u8; 16];
            getrandom::getrandom(&mut rand_sk).ok();
            let enc = encrypt_session_key(&kek, &rand_sk)?;
            (Some(enc), rand_sk)
        } else {
            (None, session_base_key)
        };

    let domain_utf16: Vec<u8> = domain
        .encode_utf16()
        .flat_map(|c| c.to_le_bytes())
        .collect();
    let user_utf16: Vec<u8> = user.encode_utf16().flat_map(|c| c.to_le_bytes()).collect();
    let host_utf16: Vec<u8> = workstation
        .encode_utf16()
        .flat_map(|c| c.to_le_bytes())
        .collect();

    let lm = if lm_response.is_empty() {
        vec![0]
    } else {
        lm_response
    };

    let flags_with_version = if version.is_some() {
        response_flags | NTLMSSP_NEGOTIATE_VERSION
    } else {
        response_flags & !NTLMSSP_NEGOTIATE_VERSION
    };

    let mic = if compute_mic_flag {
        Some([0u8; 16])
    } else {
        None
    };

    let type3_no_mic = build_type3(
        &domain_utf16,
        &user_utf16,
        &host_utf16,
        &lm,
        &nt_response,
        exported_session_key_enc.as_deref(),
        flags_with_version,
        version,
        mic,
    )?;

    let (type3_final, client_session_key) = if compute_mic_flag {
        let mic_val = compute_mic(&session_base_key, type1_raw, type2_raw, &type3_no_mic)?;
        let type3_with_mic = build_type3(
            &domain_utf16,
            &user_utf16,
            &host_utf16,
            &lm,
            &nt_response,
            exported_session_key_enc.as_deref(),
            flags_with_version,
            version,
            Some(mic_val),
        )?;
        (type3_with_mic, client_session_key)
    } else {
        (type3_no_mic, client_session_key)
    };

    Ok((type3_final, client_session_key))
}
