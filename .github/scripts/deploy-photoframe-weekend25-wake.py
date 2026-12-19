"""Back up and upgrade verified PhotoFrame wake-boundary validation; preserve settings except requested Saturday start."""
import base64, hashlib, io, json, os, re, sys, tarfile, time, urllib.request, urllib.error
from urllib.parse import urlsplit
from pathlib import Path
import websocket
from PIL import Image

TARGET = "0.1.25"
ALLOWED = ("0.1.24",)
SLUG = "local_photoframe"
FILES = ("config.yaml","src/control.py","src/main.py","src/web/app.js","src/web/index.html","src/web/style.css")

def package():
    import difflib
    base=Path("base-photoframe/photoframe_app")
    target=Path("verified-photoframe/photoframe_app")
    files={}
    commands=["#!/bin/sh","set -eu",'dst="$1"','work="$2"','test -d "$dst/src/web"',
              """grep -q '^version: "0.1.24"$' "$dst/config.yaml" """,
              'exact=0; if (cd "$dst" && sha256sum -c "$work/base.sha256" >/dev/null 2>&1); then exact=1; fi']
    awk_source=r'''function read_patch(path, out,line,n) {
  out=""; n=0
  while((getline line < path)>0){if(n++)out=out "\n";out=out line}
  close(path)
  return substr(out,1,length(out)-1)
}
BEGIN { needle=read_patch(old); replacement=read_patch(new); if(length(needle)==0)exit 41 }
{ data=data $0 "\n" }
END {
  if(length(needle)==0)exit 41
  start=index(data,needle)
  if(start==0 || index(substr(data,start+length(needle)),needle)>0)exit 42
  printf "%s",substr(data,1,start-1) replacement substr(data,start+length(needle))
}
'''
    files["exact.awk"]=awk_source.encode()
    def checksums(root):
        return "".join(hashlib.sha256((root/name).read_bytes()).hexdigest()+"  "+name+"\n" for name in FILES).encode()
    files["base.sha256"]=checksums(base);files["target.sha256"]=checksums(target)
    index=0
    for name in FILES:
        old=(base/name).read_text();new=(target/name).read_text()
        assert old.endswith("\n") and new.endswith("\n")
        a=old.splitlines(keepends=True);b=new.splitlines(keepends=True)
        groups=difflib.SequenceMatcher(a=a,b=b,autojunk=False).get_grouped_opcodes(1)
        current=old
        for group in groups:
            a0,a1=group[0][1],group[-1][2];b0,b1=group[0][3],group[-1][4]
            left="".join(a[a0:a1]);right="".join(b[b0:b1])
            prefix=0
            while prefix<min(len(left),len(right)) and left[prefix]==right[prefix]:prefix+=1
            suffix=0
            while suffix<min(len(left)-prefix,len(right)-prefix) and left[-1-suffix]==right[-1-suffix]:suffix+=1
            # Keep only the changed substring and just enough equal context to
            # match exactly once. This preserves any unrelated local changes.
            start=prefix;end_left=len(left)-suffix;end_right=len(right)-suffix
            needle=left[start:end_left];replacement=right[start:end_right]
            if name=="config.yaml":
                needle='version: "0.1.24"'
                replacement='version: "0.1.25"'
            while not needle or current.count(needle)!=1:
                if end_left<len(left) and end_right<len(right):
                    step=min(16,len(left)-end_left,len(right)-end_right)
                    end_left+=step;end_right+=step
                elif start>0:start=max(0,start-16)
                else:raise RuntimeError("Non-unique patch baseline: "+name)
                needle=left[start:end_left];replacement=right[start:end_right]
            assert current.count(needle)==1
            current=current.replace(needle,replacement,1)
            index+=1
            stem=f"patch{index:03d}"
            files[stem+".old"]=(needle+"!").encode()
            files[stem+".new"]=(replacement+"!").encode()
            commands.append(f'awk -v old="$work/{stem}.old" -v new="$work/{stem}.new" -f "$work/exact.awk" "$dst/{name}" > "$work/next" || {{ printf "PF_PATCH_BLOCK_{index:03d}\\n" >&2; exit 42; }}')
            commands.append(f'mv "$work/next" "$dst/{name}"')
        assert current==new,"Generated patch does not reproduce tested source: "+name
    commands.extend(['if test "$exact" = 1; then (cd "$dst" && sha256sum -c "$work/target.sha256" >/dev/null); fi',
                     """grep -q '^version: "0.1.25"$' "$dst/config.yaml" """,
                     'grep -q "def schedule_rows(" "$dst/src/control.py"',
                     'grep -q "function renderTimeline(rows)" "$dst/src/web/app.js"',
                     """grep -q 'id="timelineRows"' "$dst/src/web/index.html" """])
    files["apply.sh"]=("\n".join(commands)+"\n").encode()
    f=io.BytesIO()
    with tarfile.open(fileobj=f,mode="w:gz") as tar:
        for name,raw in files.items():
            entry=tarfile.TarInfo(name); entry.size=len(raw); entry.mode=0o600
            tar.addfile(entry,io.BytesIO(raw))
    return f.getvalue()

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
        before=supervisor("/addons/"+SLUG+"/info")
        version=before.get("version")
        print("BEFORE_VERSION",version if version in ALLOWED+(TARGET,) else "unexpected","STATE",before.get("state"),flush=True)
        assert version in ALLOWED and before.get("state")=="started","Unexpected production version/state; no changes"
        oldpath,oldcookie=connect_ingress(SLUG,before)
        old=json.loads(admin(oldpath,oldcookie,"api/state"))
        oldsent=old.get("seeed",{}).get("last_sent")
        oldenabled=old.get("seeed",{}).get("enabled") is True
        info=supervisor("/addons/core_ssh/info")
        assert info.get("state")=="started" and info.get("ingress"),"Existing Terminal ingress unavailable"
        path,cookie=connect_ingress("core_ssh",info)
        assert b"ttyd" in admin(path,cookie,"").lower(),"Unknown terminal client"
        auth=json.loads(admin(path,cookie,"token")).get("token","")
        assert isinstance(auth,str) and len(auth)<1024
        term=websocket.create_connection(wsorigin+path+"ws",timeout=20,redirect_limit=0,cookie=cookie,origin=origin,subprotocols=["tty"])
        term.send_binary(json.dumps({"AuthToken":auth,"columns":180,"rows":24}).encode())
        tag="X"+os.environ["GITHUB_RUN_ID"]+"X"
        def send(line):
            line=line.replace(r"\nPF%s\n",r"\nPF"+tag+r"%s\n")
            assert len(line)<=900 and "\r" not in line and "\n" not in line
            term.send_binary(b"0"+line.encode("ascii")+b"\r")
        def wait(mark,timeout=35):
            needle=("PF"+tag+mark[2:]).encode()
            error=("PF"+tag+"ERROR_PATCH").encode()
            deadline=time.monotonic()+timeout; buf=b""
            while time.monotonic()<deadline:
                term.settimeout(max(.2,deadline-time.monotonic()))
                raw=term.recv()
                if isinstance(raw,str): raw=raw.encode()
                if not raw: break
                if raw[:1]==b"0":
                    buf=(buf+raw[1:])[-8192:]
                    if error in buf:
                        blocks=re.findall(rb"PF_PATCH_BLOCK_(\d{3})",buf)
                        print("PATCH_BLOCK_FAILED",blocks[-1].decode() if blocks else "unknown",flush=True)
                        raise RuntimeError("Exact schedule patch could not be matched; no source update made")
                    if needle in buf: return
            raise RuntimeError("Terminal did not return expected result")
        send("dst=/local_apps/photoframe_app; test -d \"$dst\" && test ! -L \"$dst\" && grep -q '^version: \""+version+"\"$' \"$dst/config.yaml\" && test -z \"$(find \"$dst\" -type l -print -quit)\" && stage=$(mktemp -d /local_apps/.pf-weekend25-wake.XXXXXXXX) && printf '\\nPF%s\\n' READY")
        wait("PFREADY")
        pkg=package(); encoded=base64.b64encode(pkg).decode()
        for offset in range(0,len(encoded),640):
            block=encoded[offset:offset+640]
            marker="PFCHUNK"+str(offset)
            send("test -n \"$stage\" && printf '%s' '"+block+"' >> \"$stage/patch.b64\" && printf '\\nPF%s\\n' "+marker[2:])
            wait(marker)
        send("test -n \"$stage\" && base64 -d \"$stage/patch.b64\" > \"$stage/patch.tgz\" && printf '%s  %s\\n' '"+hashlib.sha256(pkg).hexdigest()+"' \"$stage/patch.tgz\" | sha256sum -c >/dev/null && tar -xzf \"$stage/patch.tgz\" -C \"$stage\" && mkdir \"$stage/new\" && cp -a \"$dst/.\" \"$stage/new/\" && printf '\\nPF%s\\n' COPIED")
        wait("PFCOPIED",60)
        send("if test -n \"$stage\" && sh \"$stage/apply.sh\" \"$stage/new\" \"$stage\"; then printf '\\nPF%s\\n' PATCHED; else printf '\\nPF%s\\n' ERROR_PATCH; fi")
        wait("PFPATCHED")
        backup="/config/.photoframe-source-before-weekend25-wake-"+os.environ["GITHUB_RUN_ID"]+".tgz"
        send("test -n \"$stage\" && test ! -e '"+backup+"' && (umask 077; set -C; tar -czf - -C /local_apps photoframe_app > '"+backup+"') && chmod 755 \"$stage/new\" && mv \"$dst\" \"$stage/old\" && (mv \"$stage/new\" \"$dst\" || { mv \"$stage/old\" \"$dst\"; false; }) && printf '\\nPF%s\\n' STAGED")
        wait("PFSTAGED",120)
        print("SOURCE_BACKED_UP_AND_PATCHED",flush=True)
        # Source backup remains available. Remove transient copied old source.
        send("test -n \"$stage\" && case \"$stage\" in /local_apps/.pf-weekend25-wake.*) rm -rf -- \"$stage\" && printf '\\nPF%s\\n' CLEAN;; esac")
        wait("PFCLEAN",90)
        term.close(); term=None
        supervisor("/store/reload","post",100)
        store=supervisor("/store/addons/"+SLUG)
        assert store.get("version_latest")==TARGET or store.get("version")==TARGET,"New version not detected"
        supervisor("/store/addons/"+SLUG+"/update","post",600)
        after=supervisor("/addons/"+SLUG+"/info")
        assert after.get("version")==TARGET,"Update not installed"
        assert after.get("network")==before.get("network") and after.get("boot")==before.get("boot"),"Unexpected app settings change"
        if after.get("state")!="started":
            supervisor("/addons/"+SLUG+"/start","post",90)
            after=supervisor("/addons/"+SLUG+"/info")
        assert after.get("state")=="started"
        print("HA_APP_VERSION",TARGET,"RUNNING",flush=True)
        apppath,appcookie=connect_ingress(SLUG,after)
        state=None
        for _ in range(50):
            try:
                state=json.loads(admin(apppath,appcookie,"api/state"))
                if state.get("session"): break
            except (OSError,ValueError): pass
            time.sleep(3)
        assert state and state.get("session"),"Updated admin endpoint unavailable"
        assert (state.get("seeed",{}).get("enabled") is True)==oldenabled,"Existing delivery setting changed"
        assert state["settings"]["schedule"]==old["settings"]["schedule"],"Saved schedule unexpectedly changed"
        expected=dict(old["settings"]["schedule"])
        expected.update(weekend_start="07:00")
        assert expected["morning"]=="07:00","Morning schedule changed since requested; not overwriting it"
        if expected!=state["settings"]["schedule"]:
            admin(apppath,appcookie,"api/config",json.dumps({"schedule":expected}).encode(),state["session"])
            state=json.loads(admin(apppath,appcookie,"api/state"))
        assert state["settings"]["schedule"]==expected,"Weekend schedule settings not verified"
        time.sleep(8)
        state=json.loads(admin(apppath,appcookie,"api/state"))
        assert state["settings"]["schedule"]==expected,"Schedule did not persist after refresh"
        print("SCHEDULE_SAVED_AND_REFRESHED",state["settings"]["schedule"],flush=True)
        for key in ("child_map","archive","sync_enabled","sync_time","sync_button","sync_sensor","words_provider","art_provider","kids_summary_provider"):
            assert state["settings"].get(key)==old["settings"].get(key),"Existing application setting changed"
        assert state["seeed"].get("device_id")==old["seeed"].get("device_id"),"Existing display assignment changed"
        print("SETTINGS_PRESERVED_AND_WEEKEND_TIMES_VERIFIED",flush=True)
        js=admin(apppath,appcookie,"app.js")
        css=admin(apppath,appcookie,"style.css")
        html=admin(apppath,appcookie,"")
        assert b"function renderTimeline(rows)" in js and b"function artworkLink(" in js
        assert b".timeline-row.current-day" in css and b'id="timelineRows"' in html
        assert b'id="scheduleMessage"' in html and b'$("scheduleMessage")' in js
        rows=state["schedule_rows"]
        assert [row["key"] for row in rows]==["weekday","saturday","sunday"]
        sat,sun=rows[1]["segments"],rows[2]["segments"]
        assert sat==[
            {"start":"00:00","end":"07:00","minutes":420,"mode":"info","quiet":True},
            {"start":"07:00","end":expected["quiet"],"minutes":int(expected["quiet"][:2])*60+int(expected["quiet"][3:])-420,"mode":"art","quiet":False},
            {"start":expected["quiet"],"end":"24:00","minutes":1440-int(expected["quiet"][:2])*60-int(expected["quiet"][3:]),"mode":"art","quiet":True}
        ],"Saturday timeline did not collapse the old morning notice slot"
        assert all(x["mode"]=="art" for x in sun if x["start"]<expected["weekend_end"])
        assert any(x["start"]==expected["weekend_end"] and x["mode"]=="info" for x in sun)
        print("SATURDAY_TIMELINE",[(x["start"],x["end"],x["mode"],x["quiet"]) for x in sat],flush=True)
        print("SUNDAY_TIMELINE",[(x["start"],x["end"],x["mode"],x["quiet"]) for x in sun],flush=True)
        assert all(sum(x["minutes"] for x in row["segments"])==1440 for row in rows)
        print("WEEKEND_TIME_BARS_AND_CONTINUITY_VERIFIED",flush=True)
        for _ in range(45):
            state=json.loads(admin(apppath,appcookie,"api/state"))
            mode=state.get("published_mode")
            if mode in ("info","art") and mode==state.get("mode"):
                try:
                    png=admin(apppath,appcookie,"api/preview.png")
                    with Image.open(io.BytesIO(png)) as im:
                        assert im.format=="PNG" and im.size==(800,480)
                    break
                except (OSError,ValueError): pass
            time.sleep(3)
        else: raise RuntimeError("Scheduled image not verified")
        print("CURRENT_PNG_VERIFIED",mode,"800x480","SLOTS",len(state.get("slot_times",[])),"ARTWORKS",len(state.get("artwork",[])),flush=True)
        print("SENSECRAFT_ENABLED_UNCHANGED",oldenabled,flush=True)
        print("UPDATE_COMPLETE",flush=True)
    finally:
        if term: term.close()
        sock.close()

if __name__=="__main__":
    try: main()
    except Exception as exc:
        print("FAILED",type(exc).__name__,str(exc) if isinstance(exc,(AssertionError,RuntimeError)) else "",flush=True)
        sys.exit(1)
