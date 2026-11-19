#!/usr/bin/env bash
# Signed SAML responses and IdP metadata for src/saml.rs's tests, signed by xmlsec1 so the verifier
# is checked against an independent signer. Needs xmlsec1 and openssl. The signing keys are thrown
# away: a rerun makes new keys and replaces every fixture.
set -euo pipefail
out="$(cd "$(dirname "$0")/.." && pwd)/tests/fixtures/saml"
mkdir -p "$out"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

IDP=https://idp.example.test/adfs/services/trust
ACS=https://access.example.test/api/saml/acs
SP=https://access.example.test/api/saml/metadata
SID=S-1-5-21-1004336348-1177238915-682003330-1105
AT=2026-10-08T12:00:00Z

for k in a b; do
  openssl req -x509 -newkey rsa:2048 -nodes -sha256 -days 36500 \
    -subj "/CN=idp.example.test signing $k" \
    -keyout "$work/key-$k.pem" -out "$work/cert-$k.pem" 2>/dev/null
done
cert() { openssl x509 -in "$work/cert-$1.pem" -outform DER | base64 -w0; }

# A signature template over the element with ID $1, as ADFS and Entra ID send it.
sig() {
  printf '%s' "<ds:Signature xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\"><ds:SignedInfo><ds:CanonicalizationMethod Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\"/><ds:SignatureMethod Algorithm=\"http://www.w3.org/2001/04/xmldsig-more#rsa-sha256\"/><ds:Reference URI=\"#$1\"><ds:Transforms><ds:Transform Algorithm=\"http://www.w3.org/2000/09/xmldsig#enveloped-signature\"/><ds:Transform Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\"/></ds:Transforms><ds:DigestMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha256\"/><ds:DigestValue/></ds:Reference></ds:SignedInfo><ds:SignatureValue/><ds:KeyInfo><ds:X509Data/></ds:KeyInfo></ds:Signature>"
}

# $1: the assertion's signature template, or nothing.
assertion() {
  printf '%s' "<saml:Assertion xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" ID=\"_a1\" Version=\"2.0\" IssueInstant=\"$AT\"><saml:Issuer>$IDP</saml:Issuer>$1<saml:Subject><saml:NameID Format=\"urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified\">jdoe@corp.example.test</saml:NameID><saml:SubjectConfirmation Method=\"urn:oasis:names:tc:SAML:2.0:cm:bearer\"><saml:SubjectConfirmationData InResponseTo=\"_req1\" NotOnOrAfter=\"2026-10-08T12:05:00Z\" Recipient=\"$ACS\"/></saml:SubjectConfirmation></saml:Subject><saml:Conditions NotBefore=\"2026-10-08T11:59:00Z\" NotOnOrAfter=\"2026-10-08T13:00:00Z\"><saml:AudienceRestriction><saml:Audience>$SP</saml:Audience></saml:AudienceRestriction></saml:Conditions><saml:AttributeStatement><saml:Attribute Name=\"http://schemas.microsoft.com/ws/2008/06/identity/claims/primarysid\"><saml:AttributeValue>$SID</saml:AttributeValue></saml:Attribute></saml:AttributeStatement><saml:AuthnStatement AuthnInstant=\"$AT\" SessionIndex=\"_a1\"><saml:AuthnContext><saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport</saml:AuthnContextClassRef></saml:AuthnContext></saml:AuthnStatement></saml:Assertion>"
}

# $1: the response's signature template, or nothing; $2: the assertion.
response() {
  printf '%s' "<samlp:Response xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:protocol\" xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" ID=\"_r1\" Version=\"2.0\" IssueInstant=\"$AT\" Destination=\"$ACS\" InResponseTo=\"_req1\"><saml:Issuer>$IDP</saml:Issuer>$1<samlp:Status><samlp:StatusCode Value=\"urn:oasis:names:tc:SAML:2.0:status:Success\"/></samlp:Status>$2</samlp:Response>"
}

# Signs the first Signature template in $2 with key $1 into $3.
sign() {
  xmlsec1 --sign --privkey-pem "$work/key-$1.pem,$work/cert-$1.pem" \
    --id-attr:ID urn:oasis:names:tc:SAML:2.0:assertion:Assertion \
    --id-attr:ID urn:oasis:names:tc:SAML:2.0:protocol:Response \
    --id-attr:ID urn:oasis:names:tc:SAML:2.0:protocol:Extensions \
    --output "$3" "$2"
}

# A signed document without its XML declaration, for embedding.
inner() { sed '1{/^<?xml/d}' "$1"; }

for k in a b; do
  assertion "$(sig _a1)" > "$work/assertion.xml"
  sign "$k" "$work/assertion.xml" "$work/assertion-$k.xml"
done
response "" "$(inner "$work/assertion-a.xml")" > "$out/response-assertion-signed.xml"
response "" "$(inner "$work/assertion-b.xml")" > "$out/response-key-b.xml"
response "$(sig _r1)" "$(inner "$work/assertion-a.xml")" > "$work/both.xml"
sign a "$work/both.xml" "$out/response-both-signed.xml"
response "$(sig _r1)" "$(assertion "")" > "$work/response-only.xml"
sign a "$work/response-only.xml" "$out/response-response-signed.xml"
# The signed assertion, and a second signature by the same key on an element that is neither the
# Response nor the Assertion: a valid signature in a place the proxy does not accept one.
both=$(response "" "$(inner "$work/assertion-a.xml")")
printf '%s' "${both/<samlp:Status>/<samlp:Extensions ID=\"_e1\">$(sig _e1)</samlp:Extensions><samlp:Status>}" > "$work/elsewhere.xml"
sign a "$work/elsewhere.xml" "$out/response-signed-elsewhere.xml"

# The signature AD FS 3.0 and later write, as on their own signed federation metadata (Microsoft's
# IdentityModel test data, adfs-v3-metadata.xml and adfs-v4-metadata.xml): ds-prefixed, with KeyInfo
# making the signature namespace the default. Indented, with whitespace between every element.
sig_adfs() {
  cat <<EOF
<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
      <ds:SignedInfo>
        <ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#" />
        <ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256" />
        <ds:Reference URI="#$1">
          <ds:Transforms>
            <ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature" />
            <ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#" />
          </ds:Transforms>
          <ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256" />
          <ds:DigestValue></ds:DigestValue>
        </ds:Reference>
      </ds:SignedInfo>
      <ds:SignatureValue></ds:SignatureValue>
      <KeyInfo xmlns="http://www.w3.org/2000/09/xmldsig#">
        <X509Data>
          <X509Certificate></X509Certificate>
        </X509Data>
      </KeyInfo>
    </ds:Signature>
EOF
}
# A response laid out as Microsoft's sample response is (learn.microsoft.com, "Single sign-on SAML
# protocol"): unprefixed assertion elements, indented, the assertion signed in the AD FS form.
cat > "$work/adfs.xml" <<EOF
<samlp:Response ID="_r1" Version="2.0" IssueInstant="$AT" Destination="$ACS" InResponseTo="_req1" xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol">
  <Issuer xmlns="urn:oasis:names:tc:SAML:2.0:assertion">$IDP</Issuer>
  <samlp:Status>
    <samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success" />
  </samlp:Status>
  <Assertion ID="_a1" IssueInstant="$AT" Version="2.0" xmlns="urn:oasis:names:tc:SAML:2.0:assertion">
    <Issuer>$IDP</Issuer>
    $(sig_adfs _a1)
    <Subject>
      <NameID>jdoe@corp.example.test</NameID>
      <SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">
        <SubjectConfirmationData InResponseTo="_req1" NotOnOrAfter="2026-10-08T12:05:00Z" Recipient="$ACS" />
      </SubjectConfirmation>
    </Subject>
    <Conditions NotBefore="2026-10-08T11:59:00Z" NotOnOrAfter="2026-10-08T13:00:00Z">
      <AudienceRestriction>
        <Audience>$SP</Audience>
      </AudienceRestriction>
    </Conditions>
    <AttributeStatement>
      <Attribute Name="http://schemas.microsoft.com/ws/2008/06/identity/claims/primarysid">
        <AttributeValue>$SID</AttributeValue>
      </Attribute>
    </AttributeStatement>
    <AuthnStatement AuthnInstant="$AT" SessionIndex="_a1">
      <AuthnContext>
        <AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport</AuthnContextClassRef>
      </AuthnContext>
    </AuthnStatement>
  </Assertion>
</samlp:Response>
EOF
sign a "$work/adfs.xml" "$out/response-adfs.xml"

# The Entra ID and AD FS 2.0 form (Microsoft's IdentityModel Saml2Token_Valid, adfs-v2-metadata.xml):
# the signature namespace is the default, nothing prefixed.
sig_entra() {
  sig "$1" | sed -e 's/xmlns:ds=/xmlns=/' -e 's/ds://g'
}
response "" "$(assertion "$(sig_entra _a1)")" > "$work/entra.xml"
sign a "$work/entra.xml" "$out/response-entra.xml"

# Every optional part the accepted shape has: an Id where the signature schema allows one, a
# KeyName (Keycloak sends one) and a KeyValue (PingFederate can be set to send one), and
# InclusiveNamespaces on both exclusive c14n steps, naming a prefix the assertion declares but does
# not use, so the digest depends on it.
sig_full() {
  local inc='<ec:InclusiveNamespaces xmlns:ec="http://www.w3.org/2001/10/xml-exc-c14n#" PrefixList="xs"/>'
  printf '%s' "<ds:Signature xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\" Id=\"_s1\"><ds:SignedInfo Id=\"_s2\"><ds:CanonicalizationMethod Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\">$inc</ds:CanonicalizationMethod><ds:SignatureMethod Algorithm=\"http://www.w3.org/2001/04/xmldsig-more#rsa-sha256\"/><ds:Reference Id=\"_s3\" URI=\"#$1\"><ds:Transforms><ds:Transform Algorithm=\"http://www.w3.org/2000/09/xmldsig#enveloped-signature\"/><ds:Transform Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\">$inc</ds:Transform></ds:Transforms><ds:DigestMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha256\"/><ds:DigestValue/></ds:Reference></ds:SignedInfo><ds:SignatureValue Id=\"_s4\"/><ds:KeyInfo Id=\"_s5\"><ds:KeyName>idp signing a</ds:KeyName><ds:X509Data/><ds:KeyValue/></ds:KeyInfo></ds:Signature>"
}
full=$(assertion "$(sig_full _a1)")
full=${full/ID=\"_a1\"/xmlns:xs=\"http://www.w3.org/2001/XMLSchema\" ID=\"_a1\"}
response "" "$full" > "$work/full.xml"
sign a "$work/full.xml" "$out/response-full-shape.xml"

# SimpleSAMLphp's form (simplesamlphp/saml2 4.x, Assertion::toXML and addAttributeStatement): xsi
# and xs declared on the Assertion, each AttributeValue typed xsi:type="xs:string", a null value
# written xsi:nil="true", and both the Response and the Assertion signed, SimpleSAMLphp's default.
# Exclusive c14n declares xsi again on every AttributeValue, in each of the two signatures. A
# groups attribute fills the response close to the 256 KiB limit.
XSI=http://www.w3.org/2001/XMLSchema-instance
XS=http://www.w3.org/2001/XMLSchema
groups=$(for i in $(seq 1 2500); do printf '<saml:AttributeValue xsi:type="xs:string">group-%05d</saml:AttributeValue>' "$i"; done
  for i in $(seq 1 1500); do printf '<saml:AttributeValue xsi:nil="true"/>'; done)
ssp=$(assertion "$(sig _a1)")
ssp=${ssp/ID=\"_a1\"/xmlns:xsi=\"$XSI\" xmlns:xs=\"$XS\" ID=\"_a1\"}
ssp=${ssp/<saml:AttributeValue>$SID/<saml:AttributeValue xsi:type=\"xs:string\">$SID}
ssp=${ssp/<\/saml:AttributeStatement>/<saml:Attribute Name=\"groups\" NameFormat=\"urn:oasis:names:tc:SAML:2.0:attrname-format:basic\">$groups</saml:Attribute></saml:AttributeStatement>}
printf '%s' "$ssp" > "$work/ssp-assertion.xml"
sign a "$work/ssp-assertion.xml" "$work/ssp-assertion-a.xml"
response "$(sig _r1)" "$(inner "$work/ssp-assertion-a.xml")" > "$work/ssp.xml"
sign a "$work/ssp.xml" "$out/response-simplesamlphp.xml"

# $1: the KeyDescriptors.
metadata() {
  printf '%s\n' "<md:EntityDescriptor xmlns:md=\"urn:oasis:names:tc:SAML:2.0:metadata\" entityID=\"$IDP\"><md:IDPSSODescriptor protocolSupportEnumeration=\"urn:oasis:names:tc:SAML:2.0:protocol\">$1<md:SingleSignOnService Binding=\"urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST\" Location=\"https://idp.example.test/adfs/ls/\"/><md:SingleSignOnService Binding=\"urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect\" Location=\"https://idp.example.test/adfs/ls/\"/></md:IDPSSODescriptor></md:EntityDescriptor>"
}
key() {
  printf '%s' "<md:KeyDescriptor use=\"$1\"><ds:KeyInfo xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\"><ds:X509Data><ds:X509Certificate>$(cert "$2")</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>"
}
# Key b is the encryption key here, which must not verify a signature.
metadata "$(key signing a)$(key encryption b)" > "$out/idp-metadata.xml"
# A certificate rollover: the new key listed first.
metadata "$(key signing b)$(key signing a)" > "$out/idp-metadata-rollover.xml"
# Signing certificates of other key sizes and types, for the checks made when metadata is read:
# 8200 bits is over the 8192 rsa 0.10 reads.
for k in rsa:1024 rsa:2047 rsa:2048 rsa:8192 rsa:8200 ec:p256; do
  name=${k/:/-}
  case $k in
    ec:*) newkey=(-newkey ec -pkeyopt ec_paramgen_curve:P-256) ;;
    *) newkey=(-newkey "$k") ;;
  esac
  openssl req -x509 "${newkey[@]}" -nodes -sha256 -days 36500 -subj "/CN=idp.example.test $name" \
    -keyout "$work/key-$name.pem" -out "$work/cert-$name.pem" 2>/dev/null
  metadata "$(key signing "$name")" > "$out/idp-metadata-$name.xml"
done
ls -l "$out"
