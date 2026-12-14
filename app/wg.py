import base64, os
P=2**255-19
_BASE=b"\x09"+b"\x00"*31
def _x25519(k,u):
    k=bytearray(k); k[0]&=248; k[31]&=127; k[31]|=64
    n=int.from_bytes(k,"little"); x1=int.from_bytes(u,"little")&((1<<255)-1)
    x2,z2,x3,z3=1,0,x1,1; swap=0
    for t in reversed(range(255)):
        kt=(n>>t)&1; swap^=kt
        if swap: x2,x3=x3,x2; z2,z3=z3,z2
        swap=kt
        a=(x2+z2)%P; aa=a*a%P; b=(x2-z2)%P; bb=b*b%P; e=(aa-bb)%P
        c=(x3+z3)%P; d=(x3-z3)%P; da=d*a%P; cb=c*b%P
        x3=pow(da+cb,2,P); z3=x1*pow(da-cb,2,P)%P
        x2=aa*bb%P; z2=e*(aa+121665*e)%P
    if swap: x2,x3=x3,x2; z2,z3=z3,z2
    return (x2*pow(z2,P-2,P)%P).to_bytes(32,"little")
def gen_keypair():
    priv=os.urandom(32); pub=_x25519(priv,_BASE)
    return base64.b64encode(priv).decode(), base64.b64encode(pub).decode()
def pubkey(priv_b64):
    return base64.b64encode(_x25519(base64.b64decode(priv_b64),_BASE)).decode()
def gen_psk():
    import os as _os
    return base64.b64encode(_os.urandom(32)).decode()
