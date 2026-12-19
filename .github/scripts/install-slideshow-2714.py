import json, os, re, time, urllib.request
from urllib.parse import urlsplit
class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs):return None
op=urllib.request.build_opener(NoRedirect())
u=urlsplit(os.environ["HA_URL"].strip())
assert u.scheme=="https" and u.hostname and u.path in ("","/") and not (u.username or u.password or u.query or u.fragment)
tok=os.environ["HA_TOKEN"].strip()
assert tok
base="https://"+u.netloc+"/api/services/y700adb/"
def call(service,data={}):
    r=urllib.request.Request(base+service+"?return_response",data=json.dumps(data).encode(),headers={"Authorization":"Bearer "+tok,"Content-Type":"application/json"},method="POST")
    with op.open(r,timeout=150 if service=="install_apk" else 25) as f:return json.load(f)["service_response"]
def version(status):
    m=re.fullmatch(r"\s*versionName=(\d+\.\d+\.\d+)\s*",status.get("slideshow",""))
    return m.group(1) if m else "unavailable"
x=call("status")
v=version(x)
print("Y700_BEFORE",v,flush=True)
assert v in ("2.7.13","2.7.14"),"Unexpected installed version; no write"
if v=="2.7.13":
    y=call("install_apk",{"version":"2.7.14","confirm":True})
    assert y.get("installed") is True and y.get("version_requested")=="2.7.14"
    assert y.get("sha256")=="sha256:d8455c564c212f199c4117894d9401e3b26b9672a6903888b57e2f5df9f51b4b","Release digest mismatch"
    print("APK_INSTALL_RESULT",True,"DIGEST_VERIFIED",True,flush=True)
else:
    print("ALREADY_INSTALLED",True,flush=True)
for _ in range(4):
    z=call("status")
    current=version(z)
    if current=="2.7.14" and z.get("hardware_serial")==x.get("hardware_serial"):
        print("Y700_VERIFIED","2.7.14",flush=True);break
    time.sleep(2)
else:raise RuntimeError("Y700 version read-back did not verify")
