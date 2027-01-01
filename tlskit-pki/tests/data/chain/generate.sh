#!/usr/bin/env bash
# How the fixtures of this directory were made, once, with Git's openssl 3.5.6 (an oracle, docs/notes/oracles.md).
# The tests run no OpenSSL. Run from this directory; the CA keys are thrown away, so a run replaces every file.
set -euo pipefail
export MSYS_NO_PATHCONV=1 MSYS2_ARG_CONV_EXCL='*'
work=work; mkdir -p "$work"
FROM=20200101000000Z
TO=20500101000000Z

key() { # name algorithm
  case $2 in
    p256) openssl genpkey -quiet -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$work/$1.key" ;;
    p384) openssl genpkey -quiet -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out "$work/$1.key" ;;
    rsa) openssl genpkey -quiet -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$work/$1.key" ;;
    ed25519) openssl genpkey -quiet -algorithm ED25519 -out "$work/$1.key" ;;
  esac
}

# cert name subject issuer(or "self") extensions [notBefore notAfter] [extra x509 options...]
cert() {
  local name=$1 subject=$2 issuer=$3 ext=$4 from=${5:-$FROM} to=${6:-$TO}
  shift 4
  [ $# -ge 2 ] && shift 2 || true
  printf '%b\n' "$ext" >"$work/ext"
  openssl req -new -key "$work/$name.key" -subj "/CN=$subject" -out "$work/csr" 2>/dev/null
  if [ "$issuer" = self ]; then
    openssl x509 -req -in "$work/csr" -signkey "$work/$name.key" -extfile "$work/ext" \
      -not_before "$from" -not_after "$to" -out "$name.crt.pem" "$@" 2>/dev/null
  else
    openssl x509 -req -in "$work/csr" -CA "$issuer.crt.pem" -CAkey "$work/$issuer.key" -extfile "$work/ext" \
      -not_before "$from" -not_after "$to" -out "$name.crt.pem" "$@" 2>/dev/null
  fi
}

CA='basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid:always'
leaf_ext() { # eku san
  echo "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=$1\nsubjectAltName=$2\nauthorityKeyIdentifier=keyid:always"
}
SAN='DNS:good.example.test,IP:192.0.2.1,IP:2001:db8::1'

key root p256;  cert root "chain root" self "$CA"
key int p256;   cert int "chain intermediate" root "$CA"
key other p256; cert other "another root" self "$CA"
key nc p256;    cert nc "constrained intermediate" root "$CA\nnameConstraints=critical,permitted;DNS:allowed.test"

# Every leaf has the one key that is kept: leaf.pk8.pem.
openssl genpkey -quiet -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out leaf.pk8.pem
leaf() { # name issuer eku san [notBefore notAfter]
  cp leaf.pk8.pem "$work/$1.key"
  cert "$1" "$1" "$2" "$(leaf_ext "$3" "$4")" "${5:-$FROM}" "${6:-$TO}"
}
leaf good int serverAuth "$SAN"
leaf expired int serverAuth "$SAN" 20200101000000Z 20210101000000Z
leaf future int serverAuth "$SAN" 20450101000000Z 20500101000000Z
leaf client-eku int clientAuth "$SAN"
leaf any-eku int anyExtendedKeyUsage "$SAN"
leaf wildcard int serverAuth 'DNS:*.example.test'
leaf constrained nc serverAuth "$SAN"
leaf allowed nc serverAuth 'DNS:www.allowed.test'

# Other signature algorithms: an RSA root signing with RSASSA-PSS, a P-384 CA signing with SHA-256, an Ed25519 CA.
key pss-root rsa; cert pss-root "pss root" self "$CA" "$FROM" "$TO" -sigopt rsa_padding_mode:pss -sha256 -sigopt rsa_pss_saltlen:32
cp leaf.pk8.pem "$work/pss-leaf.key"
cert pss-leaf pss-leaf pss-root "$(leaf_ext serverAuth "$SAN")" "$FROM" "$TO" -sigopt rsa_padding_mode:pss -sha256 -sigopt rsa_pss_saltlen:32
key p384-root p384; cert p384-root "p384 root" self "$CA"
cp leaf.pk8.pem "$work/p384-leaf.key"
cert p384-leaf p384-leaf p384-root "$(leaf_ext serverAuth "$SAN")" "$FROM" "$TO" -sha256
key ed-root ed25519; cert ed-root "ed25519 root" self "$CA"
leaf ed-leaf ed-root serverAuth "$SAN"

# SHA-1, and CAs whose hash is as strong as their curve (2027-01-01, ROADMAP.md D43): an RSA root signing with SHA-1, a
# P-384 root signing with SHA-384 and a P-521 root signing with SHA-512.
key sha1-root rsa; cert sha1-root "sha1 root" self "$CA"
cp leaf.pk8.pem "$work/sha1-leaf.key"
cert sha1-leaf sha1-leaf sha1-root "$(leaf_ext serverAuth "$SAN")" "$FROM" "$TO" -sha1
openssl genpkey -quiet -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out "$work/sha384-root.key"
cert sha384-root "sha384 root" self "$CA" "$FROM" "$TO" -sha384
cp leaf.pk8.pem "$work/sha384-leaf.key"
cert sha384-leaf sha384-leaf sha384-root "$(leaf_ext serverAuth "$SAN")" "$FROM" "$TO" -sha384
openssl genpkey -quiet -algorithm EC -pkeyopt ec_paramgen_curve:P-521 -out "$work/p521-root.key"
cert p521-root "p521 root" self "$CA" "$FROM" "$TO" -sha512
cp leaf.pk8.pem "$work/p521-leaf.key"
cert p521-leaf p521-leaf p521-root "$(leaf_ext serverAuth "$SAN")" "$FROM" "$TO" -sha512

# Stapled OCSP responses about `good`, signed by its issuer, and one stale one.
serial() { openssl x509 -in "$1" -noout -serial | sed 's/.*=//'; }
s=$(serial good.crt.pem)
printf 'V\t500101000000Z\t\t%s\tunknown\t/CN=good\n' "$s" >"$work/good.idx"
printf 'R\t500101000000Z\t260101000000Z\t%s\tunknown\t/CN=good\n' "$s" >"$work/revoked.idx"
printf 'V\t500101000000Z\t\tAB12\tunknown\t/CN=somebody\n' >"$work/unknown.idx"
openssl ocsp -issuer int.crt.pem -cert good.crt.pem -no_nonce -reqout "$work/req.der" >/dev/null
for status in good revoked unknown; do
  openssl ocsp -index "$work/$status.idx" -CA int.crt.pem -rsigner int.crt.pem -rkey "$work/int.key" \
    -reqin "$work/req.der" -ndays 7300 -respout "ocsp-$status.der" >/dev/null 2>&1
done
# Signed by a key that is not the issuer's.
openssl ocsp -index "$work/good.idx" -CA int.crt.pem -rsigner other.crt.pem -rkey "$work/other.key" \
  -reqin "$work/req.der" -ndays 7300 -respout ocsp-forged.der >/dev/null 2>&1
rm -rf "$work"
