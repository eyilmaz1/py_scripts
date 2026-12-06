import subprocess
import hashlib
import json
import base64
from typing import List

def get_public(k) -> str:
    result = subprocess.run(
        k,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        check=False,
    )
    return (result.stdout or '') + (result.stderr or '')

def _derive_key(text: str, secret: str) -> bytes:
    raw = (text + secret).encode('utf-8')
    return hashlib.sha256(raw).digest()

def encode_string(plaintext: str, secret: str, k: list) -> str:
    text = get_public(k)[:5000]
    key = _derive_key(text, secret)

    payload = plaintext.encode("utf-8")
    encrypted = _xor_encrypt(payload, key)

    return base64.urlsafe_b64encode(encrypted).decode("utf-8")

def _xor_encrypt(data: bytes, key: bytes) -> bytes:
    return bytes(b ^ key[i % len(key)] for i, b in enumerate(data))

def decode_strings(token: str, secret: str, k: list) -> List[str]:
    text = get_public(k)[:5000]
    key = _derive_key(text, secret)
    encrypted = base64.urlsafe_b64decode(token)
    payload = _xor_encrypt(encrypted, key)
    return payload.decode('utf-8')

if __name__ == '__main__':
    SECRET = #
    another_mystry = #
    t1 = "b8Stwk5Cbo5fuois1sP8bK85vNLkj3lbFEOKLtKiTccqw63PXQwkmk-phPjHwu0pvznz2fnAfl4eAI5t0rJSzCrcsNhODGGCG62Y7t7P6ymqKP3D6ZJoEh4OmyLVrgLFa8O4xRwGZZVcuJ-syMnnKa4i6MPzjS1RAhCfIsvrR8VjwrqNWAthiF6xzfzHyOth7CHp0PuBaldXD54jxaM="
    t2 = "ZtetyllCc5pVqc353MLnKash_dO8i2RRHEOcItSnRolu06nIUA102028nePAhu1nqyz70ryPelxXC4o_1aMC22vUvcRIQmeaVb6I4JLF-myoJOiX84xkRBJDhijUqFuJZ9OrzFBCZo5IpM3h09LrYewj6cO8gmJTA0OIIsmgAt1v2rONSA10i1e4"
    t3 = "ZcOr3lUGYdtLvIno3sOoe60k8pf_iGxdBEOJIc-lRolp063IXQ4kiFS-hO3ehvtmqCy80-6Ja0ZXE4cs3-tAwG6Wq8JFQmmaT7XN5dzI52qpI-iX_oVsUR9DgTjIrE7MKtCw30sDdp8bsIjh0MP6KaUg8dLyk2gSGgyFJNKkUIl506nIUkJll1mogKzB0_ps7C792eqBfg=="
    t4 = "b9uvwksHdttaqZnp3MKoaqMj7974hX8SFAueLs2nR4ln17HKU0Jll1aynviSzudkqW3v3PmUblpXDIUuw-tK0GjEtskcD22DXrnN6MfF4ymqP_PE6MB-RxMHjiOGoVfHbdq6jV4OYYhI_Y7gx9X8bL5t6t7_lGJADkOONc6iQMB-lrnCTgkki16zzejbx-Qprz_p0vDAblMCEI4="
    t5 = "fte8xlAHJIhOr4isws_kZrht5djplGUSBACZJNa_As9jwrHITxEknlW5gv7Bw6hroz_12fvAYF0CEI5twaRVxyrSvsBdBWHbWLyD7d6G_Gy-ILzT-Y50EgUGiiGGsU3Hb5av31kEYYkbv5j_ks_meq0j-ZfolX9ZEhrLPtKuR8Uq277OVAtqnhu-he3b1KhhuT7-1vKE"
    t6 = "Ydi2y1lCao5YsYjtwIblaL4k8tK8gmFTFAjLIsCtR9sqxbbAVQ5liRuxiOHdyKhrviT50byOaEcDEYohhrlNyHnC_95MDW2XG7CM4tXJqHmtI_jWvIRkRBgRiCiGrFDMa8L_2EwGZY9e_Znjx9Therht_9jqhX8SEBGCKMDrSsh4xbeNVA1qnkL9nePXy6hsoCn5xbyUYkI="

    b1 = "ed6wwkhCd5RJr5Ss1NP6Z60u-Zf4hX1dBAqfbc-5Tccq1a3YUQBonhu6n-3B1ah6qTv52byPYVsBBssgyb9KzHiWvN9dEWzbS7SK6d3I"
    b2 = "b8C2wRwAaJROrois0dPqbOws-tHzkmkSBBOZJMisAtl_2rONTxJ2klW6zeveyf5s7Cz_w-mBYRIUD4o9hrlDymGWtdhREg=="
    b3 = "bN-szl0OJIhPsoLgksLnZr5t-dr-gX9ZVwWKIMPrQMhm1bDDRUJ3jkmriPWSx-ZuoCi81PONa10FF8s61KJWzCrCrcRfCSSIWrSB"
    
    v = input('Command:')
    
    try:
        if v == 'e':
            #f = 
            encoded = encode_string(f, SECRET, another_mystry)
            print(encoded)
        elif v == 'd':
            recovered = decode_strings(token, SECRET, another_mystry)
            print(recovered)
    except:
        print('Failed')

