//! CMS SignedData (RFC 5652) with the server's TLS certificate, for Apple
//! configuration profiles: iOS shows a signed profile as "Verified" when the
//! certificate chains to a trusted root. Signing goes through rustls' ring
//! keys (RSA PKCS#1 SHA-256, ECDSA P-256/P-384), the same constant-time code
//! the TLS listeners use. The DER is written by hand: one fixed structure.

use rustls::SignatureScheme;
use rustls::pki_types::CertificateDer;
use sha2::{Digest, Sha256, Sha384};
use x509_parser::prelude::{FromDer, X509Certificate};

use crate::{TlsError, certificates, load_pem, private_key};
use rmail_config::TlsFiles;

const OID_DATA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01];
const OID_SIGNED_DATA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02];
const OID_CONTENT_TYPE: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x03];
const OID_MESSAGE_DIGEST: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x04];
const OID_SHA256: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01];
const OID_SHA384: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02];
const OID_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
const OID_ECDSA_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];
const OID_ECDSA_SHA384: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03];

/// `content` wrapped in a CMS SignedData signed with the certificate and
/// key in `files` (chain certificates included).
pub fn cms_sign(files: &TlsFiles, content: &[u8]) -> Result<Vec<u8>, TlsError> {
    let pem = load_pem(files)?;
    let mut chain = certificates(pem.cert_pem())?;
    if let Some(extra) = pem.chain_pem() {
        for certificate in certificates(extra)? {
            if !chain.contains(&certificate) {
                chain.push(certificate);
            }
        }
    }
    cms_sign_der(&chain, pem.key_pem(), content)
}

/// [`cms_sign`] with the leaf first in `chain` and the key as PEM.
pub fn cms_sign_der(
    chain: &[CertificateDer<'_>],
    key_pem: &[u8],
    content: &[u8],
) -> Result<Vec<u8>, TlsError> {
    let leaf = chain.first().ok_or(TlsError::MissingCertificate)?;
    let (_, parsed) =
        X509Certificate::from_der(leaf.as_ref()).map_err(|_| TlsError::InvalidCertificate)?;
    let key = rustls::crypto::ring::sign::any_supported_type(&private_key(key_pem)?)
        .map_err(|_| TlsError::InvalidKeyOrMismatch)?;
    let signer = key
        .choose_scheme(&[
            SignatureScheme::RSA_PKCS1_SHA256,
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::ECDSA_NISTP384_SHA384,
        ])
        .ok_or(TlsError::InvalidKeyOrMismatch)?;
    let (digest_oid, digest, signature_oid, signature_null) = match signer.scheme() {
        SignatureScheme::RSA_PKCS1_SHA256 => {
            (OID_SHA256, Sha256::digest(content).to_vec(), OID_RSA, true)
        }
        SignatureScheme::ECDSA_NISTP256_SHA256 => (
            OID_SHA256,
            Sha256::digest(content).to_vec(),
            OID_ECDSA_SHA256,
            false,
        ),
        _ => (
            OID_SHA384,
            Sha384::digest(content).to_vec(),
            OID_ECDSA_SHA384,
            false,
        ),
    };
    // Signed attributes, in DER SET order (contentType sorts first).
    let attributes = [
        seq(&[oid(OID_CONTENT_TYPE), set(&[oid(OID_DATA)])]),
        seq(&[oid(OID_MESSAGE_DIGEST), set(&[octets(&digest)])]),
    ]
    .concat();
    // The signature covers the attributes encoded as a SET (RFC 5652 5.4).
    let signature = signer
        .sign(&tlv(0x31, &attributes))
        .map_err(|_| TlsError::InvalidKeyOrMismatch)?;
    let signer_info = seq(&[
        integer(&[1]),
        seq(&[
            parsed.tbs_certificate.issuer.as_raw().to_vec(),
            integer(parsed.tbs_certificate.raw_serial()),
        ]),
        algorithm(digest_oid, true),
        tlv(0xa0, &attributes),
        algorithm(signature_oid, signature_null),
        octets(&signature),
    ]);
    // SET OF in DER order.
    let mut sorted: Vec<&[u8]> = chain.iter().map(|c| c.as_ref()).collect();
    sorted.sort();
    let certificates = sorted.concat();
    let signed_data = seq(&[
        integer(&[1]),
        set(&[algorithm(digest_oid, true)]),
        seq(&[oid(OID_DATA), tlv(0xa0, &octets(content))]),
        tlv(0xa0, &certificates),
        set(&[signer_info]),
    ]);
    Ok(seq(&[oid(OID_SIGNED_DATA), tlv(0xa0, &signed_data)]))
}

fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let len = content.len();
    if len < 0x80 {
        out.push(len as u8);
    } else {
        let bytes: Vec<u8> = len
            .to_be_bytes()
            .into_iter()
            .skip_while(|b| *b == 0)
            .collect();
        out.push(0x80 | bytes.len() as u8);
        out.extend(bytes);
    }
    out.extend_from_slice(content);
    out
}

fn seq(items: &[Vec<u8>]) -> Vec<u8> {
    tlv(0x30, &items.concat())
}

fn set(items: &[Vec<u8>]) -> Vec<u8> {
    tlv(0x31, &items.concat())
}

fn oid(value: &[u8]) -> Vec<u8> {
    tlv(0x06, value)
}

fn octets(value: &[u8]) -> Vec<u8> {
    tlv(0x04, value)
}

/// `value` is the INTEGER's content bytes (already minimal, as in the certificate).
fn integer(value: &[u8]) -> Vec<u8> {
    tlv(0x02, value)
}

fn algorithm(value: &[u8], null_parameters: bool) -> Vec<u8> {
    if null_parameters {
        seq(&[oid(value), vec![0x05, 0x00]])
    } else {
        seq(&[oid(value)])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signed_profiles_verify_with_the_certificate_key() {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let params = rcgen::CertificateParams::new(vec!["mail.example.test".into()]).unwrap();
        let certificate = params.self_signed(&key).unwrap();
        let content = b"<?xml version=\"1.0\"?><plist>profile</plist>".repeat(20);
        let der = cms_sign_der(
            &[certificate.der().clone()],
            key.serialize_pem().as_bytes(),
            &content,
        )
        .unwrap();

        // Well-formed DER, nothing trailing.
        let (rest, _) = x509_parser::der_parser::parse_der(&der).unwrap();
        assert!(rest.is_empty());
        // The content is embedded, and the signature over the signed
        // attributes (as a SET) verifies with the certificate's key.
        let attributes = [
            seq(&[oid(OID_CONTENT_TYPE), set(&[oid(OID_DATA)])]),
            seq(&[
                oid(OID_MESSAGE_DIGEST),
                set(&[octets(&Sha256::digest(&content))]),
            ]),
        ]
        .concat();
        let signed = tlv(0xa0, &attributes);
        let at = der
            .windows(signed.len())
            .position(|w| w == signed.as_slice())
            .unwrap();
        let tail = &der[at + signed.len()..];
        let algorithm = algorithm(OID_ECDSA_SHA256, false);
        assert!(tail.starts_with(&algorithm));
        let signature = &tail[algorithm.len()..];
        assert_eq!(signature[0], 0x04);
        let signature = &signature[2..2 + signature[1] as usize];
        let (_, parsed) = X509Certificate::from_der(certificate.der()).unwrap();
        let public = ring::signature::UnparsedPublicKey::new(
            &ring::signature::ECDSA_P256_SHA256_ASN1,
            parsed.public_key().subject_public_key.data.to_vec(),
        );
        public.verify(&tlv(0x31, &attributes), signature).unwrap();
        assert!(der.windows(content.len()).any(|w| w == content.as_slice()));
    }
}
