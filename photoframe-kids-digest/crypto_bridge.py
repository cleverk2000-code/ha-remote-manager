from base64 import b64encode,b64decode
from json import dump,load
from pathlib import Path
from secrets import token_hex
from sys import argv,stdin,stdout
from os import urandom
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.hazmat.primitives.asymmetric import rsa,padding
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
home=Path(__file__).parent
keyfile=home/'ephemeral.pem'
oaep=padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()),algorithm=hashes.SHA256(),label=None)
def aad(op,challenge):
 if len(challenge)!=32 or any(x not in '0123456789abcdef' for x in challenge):
  raise ValueError('invalid challenge')
 return f'PhotoFrame-Kidsnote-v1:{op}:{challenge}'.encode()
def b64(d):return b64encode(d).decode('ascii')
if argv[1]=='init':
 with keyfile.open('xb') as h:
  secret=rsa.generate_private_key(public_exponent=65537,key_size=3072)
  h.write(secret.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption()))
 public=secret.public_key().public_bytes(serialization.Encoding.PEM,serialization.PublicFormat.SubjectPublicKeyInfo).decode('ascii')
 challenge=token_hex(16)
 (home/'challenge').write_text(challenge)
 dump({'public_key_pem':public,'challenge':challenge},stdout)
elif argv[1]=='open':
 e=load(stdin)
 if e['version']!=1 or e['alg']!='RSA-OAEP-256+A256GCM' or e['challenge']!=(home/'challenge').read_text():raise ValueError('unexpected envelope')
 secret=serialization.load_pem_private_key(keyfile.read_bytes(),password=None)
 session_key=secret.decrypt(b64decode(e['encrypted_key'],validate=True),oaep)
 stdout.write(AESGCM(session_key).decrypt(b64decode(e['nonce'],validate=True),b64decode(e['ciphertext'],validate=True),aad('export',e['challenge'])).decode('utf8'))
elif argv[1]=='seal':
 d=load(stdin); pk=serialization.load_pem_public_key(d.pop('submit_key_pem').encode('ascii'))
 if not isinstance(pk,rsa.RSAPublicKey) or pk.key_size!=3072:raise ValueError('invalid submission key')
 import json
 nonce=urandom(12); k=AESGCM.generate_key(bit_length=256); challenge=token_hex(16)
 ct=AESGCM(k).encrypt(nonce,json.dumps(d,ensure_ascii=False,separators=(',',':')).encode(),aad('submit',challenge))
 dump({'envelope':{'version':1,'alg':'RSA-OAEP-256+A256GCM','challenge':challenge,'encrypted_key':b64(pk.encrypt(k,oaep)),'nonce':b64(nonce),'ciphertext':b64(ct)}},stdout)
