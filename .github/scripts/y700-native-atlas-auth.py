import json,os,urllib.request,websocket,re
from urllib.parse import urlsplit
u=urlsplit(os.environ["HA_URL"].strip());token=os.environ["HA_TOKEN"].strip()
assert token and u.scheme=="https" and u.hostname and not(u.username or u.password or u.query or u.fragment) and u.path in ("","/")
origin="https://"+u.netloc
req=urllib.request.Request(origin+"/api/services/y700adb/status?return_response",data=b"{}",headers={"Authorization":"Bearer "+token,"Content-Type":"application/json"},method="POST")
with urllib.request.urlopen(req,timeout=35) as f: status=json.load(f)["service_response"]
assert re.fullmatch(r"[A-Za-z0-9_.:\[\]-]{1,200}",status["serial"])
w=websocket.create_connection("wss://"+u.netloc+"/api/websocket",timeout=30,redirect_limit=0)
assert json.loads(w.recv())["type"]=="auth_required"
w.send(json.dumps({"type":"auth","access_token":token}))
assert json.loads(w.recv())["type"]=="auth_ok"
seq=0
def ws(kind,**args):
 global seq
 seq+=1;w.send(json.dumps(dict(id=seq,type=kind,**args)))
 while True:
  r=json.loads(w.recv())
  if r.get("id")==seq:
   if not r.get("success"):raise RuntimeError(kind+" failed")
   return r.get("result")
info=ws("supervisor/api",endpoint="/addons/e22a62a5_adb_server/info",method="get",timeout=25)
info=info.get("data",info)
assert info["state"]=="started" and info["ingress"]
entry=info["ingress_entry"]
assert re.fullmatch(r"/api/hassio_ingress/[A-Za-z0-9_-]+/?",entry)
try:session=ws("hassio/ingress/session",slug="e22a62a5_adb_server")["session"]
except RuntimeError:
 r=ws("supervisor/api",endpoint="/ingress/session",method="post",data={},timeout=25)
 session=r.get("data",r)["session"]
with open("/tmp/y700-native-test.json","w") as f:json.dump({"origin":origin,"path":entry.rstrip("/")+"/","cookie":session,"transport":status["serial"],"hardware":status["hardware_serial"],"model":status["model"]},f)
os.chmod("/tmp/y700-native-test.json",0o600)
w.close()
print("ATLAS_INGRESS_READY",flush=True)
