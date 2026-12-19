import base64, json, os, re, sys, time, uuid, shlex, urllib.request, urllib.error, xml.etree.ElementTree as ET
from urllib.parse import urlsplit
import websocket
class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs): return None
def main():
    uri=urlsplit(os.environ["HA_URL"].strip())
    token=os.environ["HA_TOKEN"].strip()
    assert token and uri.scheme=="https" and uri.hostname and not (uri.username or uri.password or uri.query or uri.fragment) and uri.path in ("","/"), "Invalid HA origin"
    origin="https://"+uri.netloc
    wsorigin="wss://"+uri.netloc
    sock=websocket.create_connection(wsorigin+"/api/websocket",timeout=20,redirect_limit=0)
    term=None
    try:
        assert json.loads(sock.recv()).get("type")=="auth_required"
        sock.send(json.dumps({"type":"auth","access_token":token}))
        assert json.loads(sock.recv()).get("type")=="auth_ok","HA authentication denied"
        serial=0
        def call(typ,**params):
            nonlocal serial
            serial+=1
            sock.send(json.dumps({"id":serial,"type":typ,**params}))
            answer=json.loads(sock.recv())
            if answer.get("id")!=serial or not answer.get("success"):
                raise RuntimeError("HA request failed: "+str(answer.get("error",{}).get("code","unexpected_response")))
            return answer["result"]
        def supervisor(endpoint,method="get",timeout=30):
            sock.settimeout(timeout+15)
            result=call("supervisor/api",endpoint=endpoint,method=method,timeout=timeout)
            return result.get("data",result)
        op=urllib.request.build_opener(NoRedirect())
        req=urllib.request.Request(origin+"/api/services/y700adb/status?return_response", data=b"{}", headers={"Authorization":"Bearer "+token,"Content-Type":"application/json"},method="POST")
        with op.open(req,timeout=35) as response: status=json.load(response)["service_response"]
        transport=status["serial"]; hardware=status["hardware_serial"]; model=status["model"]
        assert re.fullmatch(r"[A-Za-z0-9_.:\[\]-]{1,200}",transport) and re.fullmatch(r"[A-Za-z0-9_.-]{1,200}",hardware),"Unexpected tablet identity"
        print("HA_TABLET_STATUS_OK",flush=True)
        def connect_ingress(slug,info):
            path=info.get("ingress_entry","").rstrip("/")+"/"
            assert re.fullmatch(r"/api/hassio_ingress/[A-Za-z0-9_-]+/",path),"Unexpected ingress path"
            try: sess=call("hassio/ingress/session",slug=slug)["session"]
            except RuntimeError: sess=supervisor("/ingress/session","post",30)["session"]
            assert re.fullmatch(r"[A-Za-z0-9_.~-]+",sess)
            return path,"ingress_session="+sess
        def admin(path,cookie,suffix,payload=None,csrf=None):
            headers={"Cookie":cookie}
            if payload is not None:
                headers.update({"Content-Type":"application/json","X-PhotoFrame-Request":csrf})
            req=urllib.request.Request(origin+path+suffix,data=payload,headers=headers)
            with op.open(req,timeout=30) as response:
                assert response.status==200
                return response.read(1500000)
        info=supervisor("/addons/core_ssh/info")
        assert info.get("state")=="started" and info.get("ingress"),"Existing Terminal ingress unavailable"
        path,cookie=connect_ingress("core_ssh",info)
        assert b"ttyd" in admin(path,cookie,"").lower(),"Unknown terminal client"
        auth=json.loads(admin(path,cookie,"token")).get("token","")
        assert isinstance(auth,str) and len(auth)<1024
        term=websocket.create_connection(wsorigin+path+"ws",timeout=20,redirect_limit=0,cookie=cookie,origin=origin,subprotocols=["tty"])
        term.send_binary(json.dumps({"AuthToken":auth,"columns":180,"rows":24}).encode())
        def send(line):
            assert len(line)<=2500 and "\r" not in line and "\n" not in line
            term.send_binary(b"0"+line.encode("utf-8")+b"\r")
        def wait(mark,timeout=35):
            deadline=time.monotonic()+timeout; buf=b""
            while time.monotonic()<deadline:
                term.settimeout(max(.2,deadline-time.monotonic()))
                raw=term.recv()
                if isinstance(raw,str): raw=raw.encode()
                if not raw: break
                if raw[:1]==b"0":
                    buf=(buf+raw[1:])[-8192:]
                    if mark.encode() in buf: return
            raise RuntimeError("Terminal did not return expected result")

        def capture(cmd,timeout=40):
            marker=uuid.uuid4().hex[:12]
            start="Y7BEGIN"+marker; end="Y7END"+marker
            line="printf '\\nY7BEGIN%s\\n' "+marker+"; { "+cmd+"; } 2>&1; printf '\\nY7END%s\\n' "+marker
            send(line)
            deadline=time.monotonic()+timeout; buf=b""
            while time.monotonic()<deadline:
                term.settimeout(min(4,max(.2,deadline-time.monotonic())))
                try:raw=term.recv()
                except websocket.WebSocketTimeoutException:
                    term.ping();continue
                if isinstance(raw,str): raw=raw.encode()
                if raw[:1]==b"0": buf+=raw[1:]
                if len(buf)>1500000: raise RuntimeError("Terminal response exceeded limit")
                if end.encode() in buf:
                    data=buf.split(start.encode(),1)[1].split(end.encode(),1)[0]
                    data=re.sub(rb"\x1b\[[0-?]*[ -/]*[@-~]",b"",data)
                    return data.decode(errors="replace").replace("\r","").strip()
            raise RuntimeError("Terminal capture timed out")
        send("stty -echo; printf '\\nY7%s\\n' ECHO_OFF")
        wait("Y7ECHO_OFF")
        print("TERMINAL_READY",flush=True)
        host="127.0.0.1"; port="5037"
        atlas=supervisor("/addons/e22a62a5_adb_server/info")
        assert atlas.get("state")=="started","Atlas ADB addon not running"
        atlas_ip=atlas.get("ip_address") or atlas.get("hostname")
        gateway=capture("ip route | awk '/^default via / {print $3;exit}'").strip()
        candidates=[host] if host!="127.0.0.1" else []
        candidates += [atlas_ip,gateway]
        candidates=list(dict.fromkeys(x for x in candidates if isinstance(x,str) and re.fullmatch(r"[A-Za-z0-9_.-]+",x)))
        helper='exec 8<>/dev/tcp/"$1"/"$2" || exit 12; req(){ printf "%04x%s" "${#1}" "$1" >&8; IFS= read -r -N 4 ack <&8; [[ "$ack" = OKAY ]] || { echo "ADB_HANDSHAKE_FAILED"; exit 13; }; }; req "host:transport:$3"; req "shell:$4"; cat <&8'
        def adb(cmd,timeout=45):
            return capture("adbshell "+shlex.quote(cmd),timeout)
        found=False
        for index,server in enumerate(candidates):
            shellfn="adbshell(){ LC_ALL=C timeout 35 bash -c "+shlex.quote(helper)+" _ "+shlex.quote(server)+" "+shlex.quote(port)+" "+shlex.quote(transport)+' "$1"; }'
            send(shellfn+"; printf '\\nY7%s\\n' ADB_READY");wait("Y7ADB_READY")
            ident=adb("getprop ro.serialno; getprop ro.boot.serialno; getprop ro.product.model")
            identities=[v.strip().casefold() for v in ident.splitlines()]
            serial_match=hardware.casefold() in identities
            model_match=model.casefold() in identities
            print("ADB_CANDIDATE",index+1,"serial_match",serial_match,"model_match",model_match,"error",next((k for k in ("Connection refused","No route to host","not found","No such file","Permission denied","timed out","Name or service not known","syntax error","ADB_HANDSHAKE_FAILED") if k.lower() in ident.lower()),"none"),flush=True)
            if serial_match and not model_match:
                more=adb("getprop ro.product.model; getprop ro.product.vendor.model; getprop ro.product.device; getprop ro.product.name; getprop ro.product.brand; pm path local.y700.googlevoice; getprop ro.serialno")
                rows=[x.strip().casefold() for x in more.splitlines()]
                family=any(re.fullmatch(r"(?:tb-?)?320f[cx].*|.*y700.*|.*legion.*",x) for x in rows)
                same=hardware.casefold() in rows
                slideshow=any(x.startswith("package:") and ("local.y700.googlevoice" in x) for x in rows)
                print("ADB_RECHECK","same_serial",same,"y700_family",family,"slideshow",slideshow,flush=True)
                model_match=same and family and slideshow
            if serial_match and model_match:
                found=True;break
        assert found,"No verified tablet ADB server from HA terminal"
        print("ADB_TARGET_VERIFIED",flush=True)








        p="local.y700.googlevoice";mel="com.iloen.melon"
        import xml.etree.ElementTree as ET
        base="am broadcast -n "+p+"/local.y700.sensevoice.MelonProbeReceiver -a "+p+".MELON_MEDIA_PROBE --es method "
        def top():
            q=adb("dumpsys window | grep -m 4 -E 'mCurrentFocus=|mFocusedApp='")
            return mel if mel in q else "com.bo.fotoo" if "com.bo.fotoo" in q else p if p in q else ""
        def nodes(pkg):
            q=adb("uiautomator dump --compressed /dev/tty 2>&1")
            i=q.find("<hierarchy");j=q.rfind("</hierarchy>")
            if i<0 or j<i:return []
            tree=ET.fromstring(q[i:j+len("</hierarchy>")])
            return [n for n in tree.iter("node") if n.get("package")==pkg]
        def label(n):return (n.get("text") or n.get("content-desc") or "").strip()
        def xy(n):
            z=re.findall(r"\d+",n.get("bounds",""))
            if len(z)!=4:return None
            a,b,c,d=map(int,z);return ((a+c)//2,(b+d)//2)
        def choose(pkg,labels,upper=False):
            if top()!=pkg:return False
            pts={xy(n) for n in nodes(pkg) if label(n) in labels and n.get("enabled")=="true" and xy(n)}
            if upper:pts={v for v in pts if v[1]<350}
            if len(pts)!=1:return False
            x,y=pts.pop()
            adb(f"input tap {x} {y}; sleep 2")
            return True
        orig=top()
        try:
            def screen_state():
                qw=adb("dumpsys window | grep -E 'mCurrentFocus=|mTopFocusedDisplayId='; dumpsys activity activities | grep -E 'topResumedActivity|mResumedActivity' | head -4")
                focus=[x for x in qw.splitlines() if "mCurrentFocus=" in x and "Window{" in x]
                resumed=[x for x in qw.splitlines() if "ResumedActivity" in x]
                def kind(lines):
                    if any(re.search(r"\bcom\.iloen\.melon\b",x,re.I) for x in lines):return "melon"
                    if any("com.bo.fotoo" in x for x in lines):return "fotoo"
                    if any(re.search(r"launcher|quickstep|legionhome",x,re.I) for x in lines):return "home"
                    if any(re.search(r"keyguard|statusbar|notification shade|systemui",x,re.I) for x in lines):return "system"
                    return "other" if lines else "none"
                return kind(focus),kind(resumed)
            guard=adb("dumpsys window policy | grep -i -E 'isKeyguardShowing|keyguardShowing|showingAndNotOccluded' | head -8")
            locked=bool(re.search(r"(?:isKeyguardShowing|keyguardShowing|showingAndNotOccluded)[=:]\s*true",guard,re.I))
            print("KEYGUARD",locked,flush=True)
            assert not locked,"Device is locked"
            print("SCREEN_BEFORE",screen_state(),flush=True)
            def launch(req):
                q=adb(req+"; sleep 2")
                print("LAUNCH_ACCEPTED","Status: ok" in q or "Events injected: 1" in q,flush=True)
                sc=screen_state()
                print("SCREEN_AFTER",sc,flush=True)
                return sc
            start="am start -W -a android.intent.action.MAIN -c android.intent.category.LAUNCHER -p "+mel
            state=launch(start)
            if state[0]!="melon":
                state=launch("monkey -p "+mel+" -c android.intent.category.LAUNCHER 1")
            # Do not export other applications, notification shade, or lock screen.
            ok_focus=lambda:screen_state()[0] in ("melon","home")
            assert ok_focus(),"No capture of unrelated or unreadable foreground"
            print("CAPTURE_FOCUS",screen_state()[0],flush=True)
            png="/data/local/tmp/dot-melon-"+uuid.uuid4().hex+".png"
            try:
                size=adb("screencap -p "+png+" && wc -c < "+png).strip()
                assert size.isdigit() and 0<int(size)<1800000,"Invalid PNG size"
                chunks=[]
                for i in range((int(size)+24575)//24576):
                    payload=adb("dd if="+png+" bs=24576 skip="+str(i)+" count=1 2>/dev/null | base64").splitlines()
                    b64="".join(t.strip() for t in payload if re.fullmatch(r"[a-zA-Z0-9+/=]+",t.strip()))
                    part=base64.b64decode(b64,validate=True)
                    assert len(part)==min(24576,int(size)-i*24576),"Incorrect PNG slice size"
                    chunks.append(part)
                image=b"".join(chunks)
            finally:
                adb("rm -f "+png)
            assert len(image)<1800000 and image.startswith(b"\x89PNG\r\n\x1a\n")
            assert ok_focus()
            import subprocess
            from pathlib import Path
            cert="-----BEGIN CERTIFICATE-----\nMIIEITCCAomgAwIBAgIUYiRaIV5ee0QYBwG9iKAvmg5FaIowDQYJKoZIhvcNAQEL\nBQAwIDEeMBwGA1UEAwwVWTcwMC1lcGhlbWVyYWwtc2NyZWVuMB4XDTI2MTIxOTAz\nNDUxM1oXDTI2MTIyMDAzNDUxM1owIDEeMBwGA1UEAwwVWTcwMC1lcGhlbWVyYWwt\nc2NyZWVuMIIBojANBgkqhkiG9w0BAQEFAAOCAY8AMIIBigKCAYEA13ZVZAz0Q6Ih\nMQoML7PMAj3ficWDxV8cIl8n/wsIFCmPX0BlSz2ozKKoWSgcgj6uNqew+eSddefv\nkRYx5MJfWBglVkVHPDC84UZ7MeRt0Fue7ONglcdGNa0u1/ReuH4EV9uCWb0Z1ttV\nU03Gdna3eVb7kwIqIAjKiRNkHPdcMkb8k8uB5HDB2v+z3MtGAENvljxf04/QPO47\n91pkn+m7XNYhHQ60LjII2yjPjaYb8gznsS7FESrjVu09sLpnyiqOi1ciyB8Yeyzx\nJGh4RhIZZpektwmzxvs23g2Vjx/INHujkUDT3z+4JbbW4y30/da5hagm3CF/0jio\nPCzI8XaoXSL5iRz7gBbxf05tAeJLzJgqUBoZ/4vrDiexuQk432VTBCJbZlK1NVA9\nM0uf7HPpEXAQeYGn/uR8CoOITGzfQv7kKWnHY+ojavtI9VlvgmLB5B9ssKAT3vpB\nC3/KaZ6h+AzafJtt34Ta+rA+gpVdraeQqDsdKxYE5c1yffMClaFlAgMBAAGjUzBR\nMB0GA1UdDgQWBBSPI1OofP1ReS5IagDPxeDLITxuwjAfBgNVHSMEGDAWgBSPI1Oo\nfP1ReS5IagDPxeDLITxuwjAPBgNVHRMBAf8EBTADAQH/MA0GCSqGSIb3DQEBCwUA\nA4IBgQBQAMCYso0Mndh1+O6ryoHW9Np59hBfNokyqRl5qt3KaZB++4l06k7Z+LKj\ncZEbwHuPXI3PQl+k2MAc8qTR+dFbNq8/bVXIi1O40+lJj34dsEvDYGDcx++VYgp/\nwg4yoB58dpKDeeuzegpnCLCnB33c9MNo5o9/17XAKHEW7/n3bZwWQZD7rnJG+pas\n+o27K95k8+8ctQ9Gg0AhS38zNF67WCdTMAsK8VKTYr82hXq1dcrpxK+2mir2dT6L\njJ+E8tPJndpTBpkrh9b1QkrUSYH7coMPTQ8eO5jGQPCmwjndRZiiJxiKNrIhsUcn\nKxucFRlR9Dod4b+sYJ0cwUbuYk/csmplUK7qQXe0C2Xo+XL643MCnPnmnlv9pnzB\n3adgU9Pk7T+koEjczsVbUQ6zFc85QvelN78jbx0KvvX4jiS+YO9gQfMty9DZjlF2\nXORB67qZTfhROdcUEdzKWmPRSJS9aWEDrERyBKkcU4PjPOqhyLi+pQZUx2Zaoh4N\no7bxPAA=\n-----END CERTIFICATE-----\\n".replace("\\n","\n")
            Path("/tmp/y700-screen-public.pem").write_text(cert)
            subprocess.run(["openssl","cms","-encrypt","-binary","-aes-256-gcm","-outform","DER","-out","melon-screen.cms","/tmp/y700-screen-public.pem"],input=image,check=True,capture_output=True)
            print("MELON_SCREEN_ENCRYPTED",True,flush=True)
        finally:
            if orig=="com.bo.fotoo":
                adb(base+"frame_open; sleep 3")
                print("FOTOO_RESTORED",top()=="com.bo.fotoo",flush=True)
    finally:
        if term:term.close()
        sock.close()
if __name__=="__main__":
    try: main()
    except Exception as e:
        print("FAILED",type(e).__name__,"line",__import__("traceback").extract_tb(e.__traceback__)[-1].lineno,flush=True)
        sys.exit(1)
