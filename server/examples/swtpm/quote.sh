#!/bin/sh
set -eu
umask 077
work=$(mktemp -d)
cd "$work"
mkdir state
export TPM2TOOLS_TCTI="swtpm:host=127.0.0.1,port=2321"
swtpm socket --tpm2 --tpmstate dir="$work/state" \
    --server type=tcp,port=2321,bindaddr=127.0.0.1 \
    --ctrl type=tcp,port=2322,bindaddr=127.0.0.1 \
    --flags not-need-init,startup-clear --daemon

tpm2_createek -G ecc -c ek.ctx -u ek.pub >/dev/null
tpm2_createak -C ek.ctx -G ecc -s ecdsa -g sha256 -c ak.ctx -u ak.pub -n ak.name >/dev/null
tpm2_flushcontext -t
tpm2_readpublic -c ak.ctx -f pem -o ak.pem >/dev/null
tpm2_flushcontext -t

hex() {
    od -An -v -tx1 "$1" | tr -d ' \n'
    printf '\n'
}

openssl pkey -pubin -in ak.pem -outform DER -out ak.der
tail -c 65 ak.der > point
hex point

while read -r operation binding; do
    [ "${#binding}" = 64 ] || exit 1
    case "$binding" in *[!a-f0-9]*) exit 1 ;; esac
    case "$operation" in
        quote) ;;
        extend7) tpm2_pcrextend "7:sha256=$(printf '%064d' 0)" ;;
        *) exit 1 ;;
    esac
    tpm2_quote -c ak.ctx -l sha256:0,7 -g sha256 -f plain -q "$binding" \
        -m quote.bin -s sig.bin -o pcrs >/dev/null
    tpm2_flushcontext -t
    tpm2_checkquote -u ak.pem -g sha256 -q "$binding" -m quote.bin \
        -s sig.bin -f pcrs >/dev/null
    hex quote.bin
    hex sig.bin
done
