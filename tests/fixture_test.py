#!/usr/bin/env python3
"""Real browser acceptance tests against disposable loopback HTTP only.
No production endpoints, secrets or live WAF services are used.
"""
import http.server, json, os, pathlib, subprocess, tempfile, threading
ROOT = pathlib.Path(__file__).resolve().parents[1]
POSTS = []
GETS = []
class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args): pass
    def do_POST(self):
        POSTS.append(self.path)
        self.send_response(500);self.end_headers()
    def do_GET(self):
        GETS.append(self.path)
        status, mime, body = 200, 'text/html', ''
        routes = {
          '/good/': '<html><title>Good</title><script src="/good.js"></script><canvas id="chart"></canvas><a href="/child/">child</a><a href="/child/#same">duplicate</a><a href="/search?q=1">query</a><a href="/huge.zip">download</a><a href="http://localhost:1/out">external</a></html>',
          '/good.js': 'window.Chart={instances:{a:{canvas:{id:"chart"},data:{labels:["today"],datasets:[{data:[12]}]}}}}; console.log("fixture info"); console.warn("fixture warning");',
          '/child/': '<title>Child</title>',
          '/dependencies/': '<script src="http://localhost:%s/good.js"></script><a href="http://localhost:%s/never-crawl/">external document</a>' % (self.server.server_port,self.server.server_port),
          '/fav404/': '<title>Optional artifacts</title><img><img src="">',
          '/external-redirect/': '',
          '/flow/': '<script>setTimeout(()=>location.replace("/flow/?passed=1"),20)</script>',
          '/flow-asset/': '<script>setTimeout(()=>location.replace("/flow-asset/?passed=1"),20)</script>',
          '/fetch-json/': '<script>fetch("/octet.json").then(r=>r.json())</script>',
          '/bad-json/': '<script>fetch("/bad-octet.json").then(r=>r.json()).catch(()=>{})</script>',
          '/octet.json': '{"ok":true}',
          '/bad-octet.json': '<html>not JSON</html>',
          '/embedded/': '<iframe src="http://localhost:%s/approved-frame/"></iframe>' % self.server.server_port,
          '/approved-frame/': '<title>Approved frame</title>',
          '/bad/': '<script src="/blocked.js"></script><script>console.error("fixture console error");throw Error("fixture exception")</script><img src="/missing.png">',
          '/blocked.js': '<script id="anubis_challenge">{}</script>',
          '/challenge/': '<script id="anubis_challenge" type="application/json">{}</script><script>console.error("challenge should not execute")</script>',
          '/denied/': 'Authentication required',
          '/fresh/': '<script>if(document.cookie.includes("seen=yes")){throw Error("LEAKED COOKIE")}document.cookie="seen=yes; Path=/"</script>',
          '/outside/': '<script src="http://localhost:1/blocked.js"></script>',
          '/post/': '<script>fetch("/state-change/",{method:"POST"}).catch(()=>{})</script>',
          '/wrong-mime/': '<script src="/html.js"></script>',
          '/html.js': '<html>HTML instead of javascript</html>',
        }
        if self.path.startswith('/fresh/'):
            routes[self.path] = routes['/fresh/']
        if self.path=='/flow/?passed=1': routes[self.path]='<title>Flow complete</title>'
        if self.path=='/flow-asset/?passed=1': routes[self.path]='<script src="/blocked.js"></script>'
        body = routes.get(self.path, 'missing')
        if self.path in ['/blocked.js','/challenge/','/flow/','/flow-asset/']: status=429
        if self.path=='/denied/': status=401
        if self.path not in routes: status=404
        if self.path=='/favicon.ico': status=404 if '/fav404/' in self.headers.get('Referer','') else 204;body=''
        if self.path=='/external-redirect/': status=302
        if self.path=='/good.js': mime='application/javascript'
        if self.path.endswith('octet.json'): mime='application/octet-stream'
        raw=body.encode();self.send_response(status)
        if self.path=='/external-redirect/': self.send_header('Location', 'http://localhost:%s/never-crawl/' % self.server.server_port)
        if self.path=='/denied/': self.send_header('WWW-Authenticate','Basic realm="fixture"')
        self.send_header('Content-Type',mime);self.send_header('Content-Length',str(len(raw)));self.end_headers();self.wfile.write(raw)

def main():
    binary=ROOT/'target/debug/isip-browser-audit'
    if not binary.exists(): raise SystemExit('Run cargo build before this test')
    server=http.server.ThreadingHTTPServer(('127.0.0.1',0),Handler)
    threading.Thread(target=server.serve_forever,daemon=True).start()
    origin=f'http://127.0.0.1:{server.server_port}'
    try:
      with tempfile.TemporaryDirectory(prefix='isip-audit-fixture-') as tmp:
        root=pathlib.Path(tmp)
        def run(name,paths,expected=(),assertions=(),depth=0,pages=20,requests=40,resource_origins=(),frame_prefixes=()):
            cfg={'seeds':[origin+p for p in paths],'allowed_origins':[origin],'excluded_prefixes':[],
              'max_pages':pages,'max_depth':depth,'max_seconds':120,'page_seconds':10,'settle_seconds':1,
              'delay_ms':10,'max_requests_per_page':requests,'max_bytes_per_page':1048576,
              'resource_origins':list(resource_origins),'frame_url_prefixes':list(frame_prefixes),
              'expected':[dict(e,url=origin+e['url']) for e in expected],
              'assertions':[dict(a,url=origin+a['url']) for a in assertions]}
            path=root/(name+'.json');path.write_text(json.dumps(cfg))
            command=[str(binary),'--config',str(path),'--output',str(root/name)]
            if os.environ.get('ISIP_AUDIT_BROWSER'): command.extend(['--browser',os.environ['ISIP_AUDIT_BROWSER']])
            result=subprocess.run(command,capture_output=True,text=True,timeout=120)
            reports=list((root/name).glob('run-*/report.json'))
            assert reports,(name,result.stdout,result.stderr)
            report=json.loads(reports[0].read_text())
            if any("Browser startup failure" in finding
                   for page in report.get("pages", [])
                   for finding in page.get("findings", [])):
                # Synthetic loopback fixtures only; show bounded startup evidence.
                for diagnostic in list(reports[0].parent.rglob("browser-stderr.log"))[:3]:
                    with diagnostic.open("rb") as stream:
                        stream.seek(0, 2)
                        stream.seek(max(0, stream.tell() - 4096))
                        print("[BROWSER STARTUP]", stream.read(4096).decode("utf-8", errors="replace"), flush=True)
            return result.returncode,report
        code,r=run('good',['/good/'],assertions=[{'url':'/good/','min_charts':1,'required_resources':['/good.js']}])
        assert r['summary']['failed']==0,(code,r)
        assert r['pages'][0]['console'], 'console events missing'
        assert r['pages'][0]['screenshot']=='screenshot.png'
        print('[PASS] Real browser, populated chart assertion, console and screenshot')
        code,r=run('bad',['/bad/'])
        text=json.dumps(r)
        assert code==1 and 'HTTP 429 Script' in text and 'fixture exception' in text and 'fixture console error' in text and 'missing.png' in text,(code,r)
        print('[PASS] Asset challenge, missing image, console.error and JS exception detected')
        code,r=run('mime',['/wrong-mime/'])
        assert code==1 and 'HTML returned for Script' in json.dumps(r)
        print('[PASS] HTTP 200 HTML masquerading as JavaScript detected')
        code,r=run('expected',['/challenge/','/denied/'],expected=[{'url':'/challenge/','status':429,'challenge':True},{'url':'/denied/','status':401}])
        assert r['summary']['failed']==0,(code,r)
        print('[PASS] Expected challenge and restricted-directory 401 classified correctly')
        code,r=run('fresh',['/fresh/','/fresh/#x'])
        assert r['summary']['visited']==1 and r['summary']['failed']==0
        code,r=run('fresh2',['/fresh/one','/fresh/two'])
        assert r['summary']['failed']==0
        print('[PASS] Fragment deduplication and clean session checks')
        code,r=run('scope',['/outside/'])
        assert code==2 and r['summary']['incomplete']==1 and r['pages'][0]['skipped_requests'],(code,r)
        print('[PASS] Outside-origin dependency blocked and marked incomplete')
        code,r=run('crawl',['/good/'],depth=2)
        assert r['summary']['visited']==2,(code,r)
        skipped=json.dumps(r['skipped_links'])
        assert 'not an HTML page' in skipped and 'outside allowed origins' in skipped and 'query/non-HTTP' in skipped
        print('[PASS] Bounded discovery, duplicate links, queries, archives and origin exclusions')
        code,r=run('limit',['/good/'],depth=2,pages=1)
        assert code==2 and r['summary']['stop_reason']=='page limit' and r['unvisited_frontier'],(code,r)
        print('[PASS] Page cap preserves unvisited coverage ledger')
        code,r=run('post',['/post/'])
        assert not POSTS and r['summary']['incomplete']==1,(code,r,POSTS)
        assert 'non-read-only method' in json.dumps(r['pages'][0]['skipped_requests'])
        print('[PASS] POST blocked before reaching fixture server')
        code,r=run('requests',['/good/'],requests=1)
        assert r['summary']['incomplete']==1 and 'request budget' in json.dumps(r)
        print('[PASS] Per-page request budget enforced')
        external='http://localhost:%s' % server.server_port
        code,r=run('deps',['/dependencies/'],depth=2,resource_origins=[external],assertions=[{'url':'/dependencies/','min_charts':1}])
        assert code==0 and r['summary']['visited']==1 and r['summary']['passed']==1,(code,r)
        assert '/never-crawl/' not in GETS
        print('[PASS] Third-party script executes without expanding crawl scope')
        code,r=run('redirect',['/external-redirect/'],resource_origins=[external])
        assert '/never-crawl/' not in GETS and r['summary']['incomplete']==1,(code,r)
        print('[PASS] Third-party document redirect remains blocked')
        code,r=run('warnings',['/fav404/'])
        assert code==0 and r['summary']['failed']==0 and r['summary']['warnings']>=1,(code,r)
        warnings=json.dumps(r['pages'][0]['warnings'])
        assert 'no source' in warnings
        print('[PASS] Empty image placeholders retained as warnings')
        code,r=run('flow',['/flow/'],expected=[{'url':'/flow/','status':200,'allow_initial_document_429':True}])
        assert code==0 and r['summary']['warnings']>=1,(code,r)
        print('[PASS] Explicit initial document 429 followed by expected success classified as a flow')
        code,r=run('flow-unexpected',['/flow/'])
        assert code==1 and 'HTTP 429 Document' in json.dumps(r)
        code,r=run('flow-asset',['/flow-asset/'],expected=[{'url':'/flow-asset/','status':200,'allow_initial_document_429':True}])
        assert code==1 and 'HTTP 429 Script' in json.dumps(r)
        print('[PASS] Unconfigured document and challenged asset failures remain failures')
        code,r=run('octet-json',['/fetch-json/'])
        assert code==0 and 'Valid JSON body' in json.dumps(r),(code,r)
        code,r=run('bad-octet',['/bad-json/'])
        assert code==1 and 'Non-JSON MIME' in json.dumps(r),(code,r)
        print('[PASS] Octet-stream JSON is parsed before reclassification; invalid bodies fail')
        code,r=run('embedded',['/embedded/'],frame_prefixes=[external+'/approved-frame/'])
        assert code==0 and '/approved-frame/' in GETS,(code,r)
        code,r=run('not-top-frame',['/external-redirect/'],frame_prefixes=[external+'/never-crawl/'])
        assert '/never-crawl/' not in GETS and r['summary']['incomplete']==1,(code,r)
        print('[PASS] Exact approved embedded frame does not enable external top-level navigation')
    finally: server.shutdown();server.server_close()
if __name__=='__main__':main()
