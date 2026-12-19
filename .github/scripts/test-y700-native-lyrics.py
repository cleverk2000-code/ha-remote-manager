import base64, json, os, re, sys, time, uuid, shlex, urllib.request, urllib.error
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
            term.send_binary(b"0"+line.encode("ascii")+b"\r")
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
            line="printf '\\nY7BEGIN%s\\n' "+marker+"; { "+cmd+"; } 2>&1 | base64 | tr -d '\\r\\n'; printf '\\nY7END%s\\n' "+marker
            send(line)
            deadline=time.monotonic()+timeout; buf=b""
            while time.monotonic()<deadline:
                term.settimeout(max(.2,deadline-time.monotonic()))
                raw=term.recv()
                if isinstance(raw,str): raw=raw.encode()
                if raw[:1]==b"0": buf+=raw[1:]
                if len(buf)>1500000: raise RuntimeError("Terminal response exceeded limit")
                if end.encode() in buf:
                    data=buf.split(start.encode(),1)[1].split(end.encode(),1)[0]
                    data=re.sub(rb"\x1b\[[0-?]*[ -/]*[@-~]",b"",data)
                    data=re.sub(rb"\x1b\][^\x07]*(?:\x07|\x1b\\)",b"",data)
                    data=re.sub(rb"[\x00-\x20\x7f]",b"",data)
                    try: return base64.b64decode(data,validate=True).decode(errors="replace")
                    except Exception:
                        print("CAPTURE_DECODE_ERROR_LENGTH",len(data),"NON_BASE64_BYTES",sum(v not in b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=" for v in data),flush=True)
                        raise
            raise RuntimeError("Terminal capture timed out")
        send("stty -echo; printf '\\nY7%s\\n' ECHO_OFF")
        wait("Y7ECHO_OFF")
        print("TERMINAL_READY",flush=True)
        view=capture("awk '/^y700adb:/{f=1;print;next} f&&/^[^[:space:]#]/{exit} f&&/^[[:space:]]+(adb_host|adb_port):/{print}' /config/configuration.yaml")
        m=re.search(r"^y700adb:\s*!include\s+([A-Za-z0-9_./-]+)",view,re.M)
        if m:
            inc=m.group(1)
            assert not inc.startswith("/") and ".." not in inc.split("/"),"Unsafe configuration include"
            view=capture("awk '/^[[:space:]]*(adb_host|adb_port):/{print}' /config/"+shlex.quote(inc))
        elif not re.search(r"^y700adb:",view,re.M):
            raise RuntimeError("ADB integration YAML location not found")
        def val(key,default):
            m=re.search(r"^\s*"+key+r":\s*(.+?)\s*$",view,re.M)
            if not m:return default
            v=m.group(1).strip().split(" #",1)[0].strip("'\"")
            if v.startswith("!secret "):
                sk=v.split(None,1)[1]
                assert re.fullmatch(r"[A-Za-z0-9_]+",sk)
                x=capture("awk '$1==\""+sk+":\" {sub(/^[^:]+:[[:space:]]*/,\"\"); print; exit}' /config/secrets.yaml")
                v=x.strip().strip("'\"")
            return v
        host=val("adb_host","127.0.0.1"); port=val("adb_port","5037")
        assert re.fullmatch(r"[A-Za-z0-9_.-]+",host) and port.isdigit() and 1<=int(port)<=65535,"Unexpected ADB server configuration"
        print("ADB_CONFIG_PARSED","custom_host",host!="127.0.0.1","custom_port",port!="5037",flush=True)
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
            if serial_match and model_match:
                found=True;break
        assert found,"No verified tablet ADB server from HA terminal"
        print("ADB_TARGET_VERIFIED",flush=True)
        def mode():
            s=adb("cmd appops get --user current com.iloen.melon SYSTEM_ALERT_WINDOW")
            m=re.search(r"SYSTEM_ALERT_WINDOW:\s*(allow|ignore|deny|default|foreground)",s)
            return m.group(1) if m else "unknown"
        def media():
            s=adb("dumpsys media_session | grep -A 28 -B 2 'package=com.iloen.melon'")
            m=re.search(r"state=PlaybackState\s*\{\s*state=(\d+)",s)
            return int(m.group(1)) if m else -1
        windows_cmd="dumpsys window windows | grep -A 45 -E 'Window #[0-9]+ .*com.iloen.melon|Window #[0-9]+ .*Slideshow Lyrics'"
        def windows(s=None):
            if s is None:s=adb(windows_cmd)
            blocks=re.split(r"(?=Window #\d+)",s)
            candidate=[b for b in blocks if "com.iloen.melon" in b and re.search(r"ty=(?:APPLICATION_OVERLAY|SYSTEM_ALERT|PHONE|SYSTEM_OVERLAY)|type=2038",b)]
            def visible(b):
                return ("mAppOpVisibility=false" not in b and "mHasSurface=false" not in b and "isVisible=false" not in b and "mViewVisibility=0x8" not in b and "mViewVisibility=0x4" not in b and ("isVisible=true" in b or "mHasSurface=true" in b or "mViewVisibility=0x0" in b))
            return len(candidate),sum(visible(b) for b in candidate),any("Slideshow Lyrics" in b for b in blocks)
        def stat(label):
            w=windows(); print(label,"mode",mode(),"melon_overlay_windows",w[0],"visible",w[1],"lrc_window",w[2],"media_state",media(),flush=True)
            return w
        original=mode()
        original_media=media()
        print("STARTING_PERMISSION",original,"STARTING_MEDIA_STATE",original_media,flush=True)
        foreground=adb("dumpsys activity activities | grep -m 1 -E 'mResumedActivity|topResumedActivity'")
        original_melon="com.iloen.melon" in foreground
        started=False
        try:
            if original_media!=3:
                if original_media==-1:
                    adb("input keyevent KEYCODE_WAKEUP; monkey -p com.iloen.melon -c android.intent.category.LAUNCHER 1 >/dev/null 2>&1")
                    time.sleep(4)
                if media()!=3 and media()!=-1:
                    adb("cmd media_session dispatch play");time.sleep(4);started=media()==3
            if media()==3:
                adb("monkey -p com.bo.fotoo -c android.intent.category.LAUNCHER 1 >/dev/null 2>&1");time.sleep(4)
            before=stat("BEFORE")
            if original!="allow" or before[1]==0:
                print("NATIVE_OVERLAY_NOT_VISIBLE_NO_PERMISSION_CHANGED",flush=True)
            else:
                # A single device-side command with a trap restores the existing allow mode even on interruption.
                restore="cmd appops set --user current com.iloen.melon SYSTEM_ALERT_WINDOW allow"
                block="cmd appops set --user current com.iloen.melon SYSTEM_ALERT_WINDOW ignore"
                cmd="trap '"+restore+"' 0 1 2 15; "+block+" && sleep 3; echo Y7BLOCKED; "+windows_cmd+"; "+restore+"; sleep 4; echo Y7RESTORED; "+windows_cmd+"; trap - 0 1 2 15"
                result=adb(cmd,50)
                hid,ret=result.split("Y7BLOCKED",1)[1].split("Y7RESTORED",1)
                hidden=windows(hid);after=windows(ret)
                print("BLOCKED",hidden,"RESTORED",after,"FINAL_MEDIA_STATE",media(),flush=True)
                print("TOGGLE_WORKED",before[1]>0 and hidden[1]==0 and after[1]>0,"PERMISSION_RESTORED",mode()==original,flush=True)
        finally:
            if mode()!=original and original in ("allow","ignore","deny","default","foreground"):
                adb("cmd appops set --user current com.iloen.melon SYSTEM_ALERT_WINDOW "+original)
            if started and media()==3:
                adb("cmd media_session dispatch pause")
            if original_melon:
                adb("monkey -p com.iloen.melon -c android.intent.category.LAUNCHER 1 >/dev/null 2>&1")
            print("FINAL_PERMISSION",mode(),"FINAL_MEDIA_STATE",media(),flush=True)
    finally:
        if term: term.close()
        sock.close()
if __name__=="__main__":
    try: main()
    except Exception as exc:
        print("FAILED",type(exc).__name__, "line", __import__("traceback").extract_tb(exc.__traceback__)[-1].lineno,flush=True)
        sys.exit(1)
