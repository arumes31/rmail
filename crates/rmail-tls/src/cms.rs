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

/// The content a CMS SignedData carries (an S/MIME `signed-data` body, BER
/// or DER, chunked OCTET STRINGs joined), its signature not checked. `None`
/// for anything else, a detached signature included.
pub fn cms_signed_content(ber: &[u8]) -> Option<Vec<u8>> {
    use x509_parser::asn1_rs::{Any, Class, FromBer, Tag};
    /// The elements inside a constructed value, up to an end-of-contents.
    fn items(data: &[u8]) -> Option<Vec<Any<'_>>> {
        let (mut rest, mut out) = (data, Vec::new());
        while !rest.is_empty() {
            let (next, any) = Any::from_ber(rest).ok()?;
            if any.class() == Class::Universal && any.tag() == Tag::EndOfContent {
                break;
            }
            out.push(any);
            rest = next;
        }
        Some(out)
    }
    /// What an `[0] EXPLICIT` holds.
    fn explicit<'a>(any: &Any<'a>) -> Option<Any<'a>> {
        (any.class() == Class::ContextSpecific && any.tag() == Tag(0) && any.header.constructed())
            .then(|| items(any.data)?.into_iter().next())?
    }
    fn octets(any: &Any<'_>, out: &mut Vec<u8>, depth: usize) -> Option<()> {
        if any.class() != Class::Universal || any.tag() != Tag::OctetString || depth > 8 {
            return None;
        }
        if !any.header.constructed() {
            out.extend_from_slice(any.data);
            return Some(());
        }
        items(any.data)?
            .iter()
            .try_for_each(|chunk| octets(chunk, out, depth + 1))
    }
    let (_, info) = Any::from_ber(ber).ok()?;
    let info = items(info.data)?;
    let kind = info.first()?;
    if kind.tag() != Tag::Oid || kind.data != OID_SIGNED_DATA {
        return None;
    }
    // SignedData: version, digestAlgorithms, encapContentInfo, ...
    let signed = items(explicit(info.get(1)?)?.data)?;
    // EncapsulatedContentInfo: eContentType, [0] eContent.
    let encapsulated = items(signed.get(2)?.data)?;
    let mut out = Vec::new();
    octets(&explicit(encapsulated.get(1)?)?, &mut out, 0)?;
    Some(out)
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
        assert_eq!(cms_signed_content(&der).as_deref(), Some(&content[..]));
    }

    #[test]
    fn signed_content_is_read_from_ber_too() {
        // Indefinite lengths and a chunked OCTET STRING, as mail clients write.
        let indefinite =
            |tag: u8, items: &[Vec<u8>]| [vec![tag, 0x80], items.concat(), vec![0, 0]].concat();
        let encapsulated = indefinite(
            0x30,
            &[
                oid(OID_DATA),
                indefinite(
                    0xa0,
                    &[indefinite(0x24, &[octets(b"Hello, "), octets(b"Bob")])],
                ),
            ],
        );
        let signed_data = indefinite(0x30, &[integer(&[1]), set(&[]), encapsulated, set(&[])]);
        let ber = indefinite(
            0x30,
            &[oid(OID_SIGNED_DATA), indefinite(0xa0, &[signed_data])],
        );
        assert_eq!(
            cms_signed_content(&ber).as_deref(),
            Some(&b"Hello, Bob"[..])
        );
        // Detached (no eContent), another content type or junk: nothing.
        let detached = seq(&[
            oid(OID_SIGNED_DATA),
            tlv(
                0xa0,
                &seq(&[integer(&[1]), set(&[]), seq(&[oid(OID_DATA)]), set(&[])]),
            ),
        ]);
        assert_eq!(cms_signed_content(&detached), None);
        let enveloped = seq(&[oid(OID_DATA), tlv(0xa0, &octets(b"x"))]);
        assert_eq!(cms_signed_content(&enveloped), None);
        assert_eq!(cms_signed_content(b"MIIB"), None);
    }
}
