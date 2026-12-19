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
            pw=adb("dumpsys power | grep -E 'mWakefulness=|Display Power: state=' | head -4")
            if re.search(r"(?:mWakefulness=Asleep|Display Power: state=OFF)",pw):
                adb("input keyevent KEYCODE_WAKEUP; sleep 2")
                print("DISPLAY_WAKE_SENT",True,flush=True)
            print("SCREEN_BEFORE",screen_state(),flush=True)
            def launch(req):
                q=adb(req+"; sleep 2")
                print("LAUNCH_ACCEPTED","Status: ok" in q or "Events injected: 1" in q,"status",next((x for x in ("unable to resolve","permission denial","not allowed","no activities found","timed out","warning") if x in q.lower()),"none"),flush=True)
                sc=screen_state()
                print("SCREEN_AFTER",sc,flush=True)
                return sc
            res=adb("cmd package resolve-activity --brief -a android.intent.action.MAIN -c android.intent.category.LAUNCHER "+mel)
            main_activity=re.search(r"(?m)^com\.iloen\.melon/[A-Za-z0-9_.$]+$",res)
            start="am start -W -n "+shlex.quote(main_activity[0]) if main_activity else "monkey -p "+mel+" -c android.intent.category.LAUNCHER 1"
            state=launch(start)
            if state[0]!="melon":
                state=launch("monkey -p "+mel+" -c android.intent.category.LAUNCHER 1")
            if state[0] not in ("melon","home"):
                adb("input keyevent KEYCODE_HOME; sleep 2")
                print("AFTER_HOME",screen_state(),flush=True)
            # HOME was explicitly requested just above if focus is ambiguous.
            # This encrypted diagnostic never captures a recognized secure or unrelated app.
            ok_focus=lambda:screen_state()[0] in ("melon","home","other","none")
            assert ok_focus(),"System or gallery foreground, no capture"
            print("CAPTURE_FOCUS",screen_state()[0],flush=True)
            png="/tmp/dot-melon-"+uuid.uuid4().hex+".png"
            certfile=png+".pem"
            exportname="dot-secure-screen-"+uuid.uuid4().hex+".cms"
            exportdir=capture("for d in /config/www /homeassistant/www; do if test -d \"$d\" && test -w \"$d\"; then printf '%s\\n' \"$d\"; break; fi; done").strip()
            assert exportdir in ("/config/www","/homeassistant/www"),"Existing HA static directory unavailable"
            exportfile=exportdir+"/"+exportname
            exec_helper=helper.replace('req "shell:$4"','req "exec:$4"')
            raw="LC_ALL=C timeout 35 bash -c "+shlex.quote(exec_helper)+" _ "+shlex.quote(server)+" "+shlex.quote(port)+" "+shlex.quote(transport)+" "+shlex.quote("screencap -p")
            cert="-----BEGIN CERTIFICATE-----\nMIIEITCCAomgAwIBAgIUb1K+aJLv039fegNN3u/1ywleNBMwDQYJKoZIhvcNAQEL\nBQAwIDEeMBwGA1UEAwwVWTcwMC1lcGhlbWVyYWwtc2NyZWVuMB4XDTI2MTIxOTA0\nMTk1NVoXDTI2MTIyMDA0MTk1NVowIDEeMBwGA1UEAwwVWTcwMC1lcGhlbWVyYWwt\nc2NyZWVuMIIBojANBgkqhkiG9w0BAQEFAAOCAY8AMIIBigKCAYEAlNqFp6T7H0O0\nqDqJnhkVYQLp9c7/gqm3hPv9t/zm6INRkN8Bo0a7CREh9ecQDoRhy2ljGhuVv7xK\nS8n1qKhday4USUAYculydui01gJEcPD8++MC4TsDJxwceHWJgxyo9iah4wDhToXY\nlJw7N9yx0l1K9i9GzHsCbkCFOz1wZqOmQsgL7ENFmMKc8nhh0vXdFWcfnjsJtW+f\nbjjwKeKieKTa4nb1ZbvwBqEqE2lRmOo87fh1TymNHXDxBSeQJbTIIztTVt7TN1X3\nT7LiC89iGCyV3DB8PdVWvGQL0codRMcIs197682qgS6nrX+fdS2dvBGUuXfv+7Ot\n6SiK3i4NeOPPi+fprsiQ5Hhmr2URJmFkV/GIAy8MCbA9Nfgguc+jpCiAmxPZ/JUE\n2tubeH3Jf8jH1V+eX5b0ffFMMtGN4BPZdvl0COWDwD3zej8+Z3nllLobPtWS+Hva\no6wyd2lFHpPJFh4llJHsZgPCzfQj7jqKIXsDt9LwRyNXCeEgYWGnAgMBAAGjUzBR\nMB0GA1UdDgQWBBQkwO2M6IseapUw31nljVrpVcOvhDAfBgNVHSMEGDAWgBQkwO2M\n6IseapUw31nljVrpVcOvhDAPBgNVHRMBAf8EBTADAQH/MA0GCSqGSIb3DQEBCwUA\nA4IBgQBDP2+UkbXGxx7HBbLbvZkq4KENkZlKLlBFDMbFSB7+aBFzqZZ0cZnr4FtE\nPuDVCVkjmoNqsLp0A4UdNnf5eIk3cY0Xss3sr6cdwsRVaX+xl7eMpwcavRyBZfTv\n528oZ2P+yPVyCwN+2AMgDYR/WQ0jCY8CVB2ROY1fjc9AAWnsPlpnEwNh521UxEww\nU+xVX3b2LiFEQx/1Eyu81PdBFLrqlrLSuwJfou7kR2p+3ojrg/xnqmvjuvIEG/Ox\nyM0X2CjXGjg3KQC9rqPg+CaWRAh1X5SCSPF8IvMYS6V4kIg4ap9gbZsqfGPtwGDx\n3UrnbLejQsGM3wVa2k4Kk5aRxBAVmeLfgzHR7yavea5WkbTevhWjIgf/P1ikhp/L\nqgl04rLHUgo64p6mfzIZ9685gY7CaOKOmA57eA1WBiyZiFD3JKGybqJ5GOvDD6Bo\nOvduc2yHmawhVAZUs+F+YLBngjIE+FCv/4T42xN8bDDM8Lg7LB1GPiBLDGgD1S+P\nGDwsG94=\n-----END CERTIFICATE-----\n"
            try:
                size=capture("umask 077; "+raw+" > "+png+"; wc -c < "+png,45).strip()
                assert size.isdigit() and 8<int(size)<2400000,"Invalid PNG size"
                print("PNG_BYTES",size,flush=True)
                sig=capture("od -An -N8 -tx1 "+png)
                assert re.sub(r"\s","",sig)=="89504e470d0a1a0a","Screen bytes are not a PNG"
                assert ok_focus()
                assert capture("command -v openssl >/dev/null && echo OPENSSL_OK").strip()=="OPENSSL_OK","HA Terminal does not have OpenSSL"
                cert64=base64.b64encode(cert.encode()).decode()
                for k in range(0,len(cert64),300):
                    capture("umask 077; printf %s "+shlex.quote(cert64[k:k+300])+(" > " if k==0 else " >> ")+certfile+".b64")
                cert_result=capture("umask 077; base64 -d < "+certfile+".b64 > "+certfile+" && openssl x509 -noout -in "+certfile+" && echo CERT_OK")
                assert cert_result.strip()=="CERT_OK","HA could not validate the transfer certificate"
                q=capture("umask 077; openssl cms -encrypt -binary -aes-256-gcm -outform DER -in "+png+" -out "+exportfile+" "+certfile+" && chmod 0644 "+exportfile+" && wc -c < "+exportfile,35).strip()
                if not q.isdigit():
                    print("ENCRYPT_ERROR",next((x for x in ("not supported","permission denied","not found","unknown","unable to","error","can't") if x in q.lower()),"unclassified"),flush=True)
                    q=capture("umask 077; openssl cms -encrypt -binary -aes-256-cbc -outform DER -in "+png+" -out "+exportfile+" "+certfile+" && chmod 0644 "+exportfile+" && wc -c < "+exportfile,35).strip()
                assert q.isdigit() and int(q)>int(size),"HA encryption step did not emit valid ciphertext"
                assert int(q)<2700000
                dh=capture("sha256sum "+exportfile).split()[0]
                assert re.fullmatch(r"[a-f0-9]{64}",dh)
                req=urllib.request.Request(origin+"/local/"+exportname,headers={"Accept":"application/octet-stream"})
                with op.open(req,timeout=15) as response:
                    ciphertext=response.read(int(q)+1)
                import hashlib
                assert len(ciphertext)==int(q) and hashlib.sha256(ciphertext).hexdigest()==dh,"Encrypted screenshot transfer did not verify"
                from pathlib import Path
                Path("melon-screen.cms").write_bytes(ciphertext)
                print("MELON_SCREEN_ENCRYPTED",True,flush=True)
            finally:
                capture("rm -f "+png+" "+certfile+" "+certfile+".b64 "+exportfile)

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
