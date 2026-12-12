"""Opt-in localhost WSGI profile. Rate limits are process-local, deliberately global."""
import os, threading, time
from collections import deque
from pathlib import Path
from .production import ROOT, check_public, directory

class Guard:
    def __init__(self,app,mode,port,clock=time.monotonic):
        self.app=app;self.mode=mode;self.port=port;self.clock=clock
        self.lock=threading.Lock();self.events={}
    def allowed(self,category,limit,seconds):
        with self.lock:
            now=self.clock();q=self.events.setdefault(category,deque())
            while q and q[0]<=now-seconds:q.popleft()
            if len(q)>=limit:return False
            q.append(now);return True
    def __call__(self,environ,start_response):
        def send(status,headers,exc_info=None):
            names={k.lower() for k,v in headers}
            for k,v in [('X-Frame-Options','DENY'),('X-Content-Type-Options','nosniff'),('Referrer-Policy','no-referrer'),('Permissions-Policy','camera=(), microphone=(), geolocation=()'),('Cache-Control','no-store')]:
                if k.lower() not in names:headers.append((k,v))
            return start_response(status,headers,exc_info)
        def simple(status,body,extra=()):
            send(status,[('Content-Type','text/plain; charset=utf-8'),('Content-Length',str(len(body))),*extra]);return [] if environ.get('REQUEST_METHOD')=='HEAD' else [body]
        if environ.get('HTTP_HOST','') not in (f'127.0.0.1:{self.port}',f'localhost:{self.port}'):
            return simple('400 Bad Request',b'Invalid host')
        path=environ.get('PATH_INFO','');method=environ.get('REQUEST_METHOD','')
        if len(environ.get('QUERY_STRING',''))>4096:return simple('414 URI Too Long',b'Query too long')
        if self.mode=='public' and method not in ('GET','HEAD'):return simple('405 Method Not Allowed',b'Read only',[('Allow','GET, HEAD')])
        if self.mode=='public' and not self.allowed('public',120,60):return simple('429 Too Many Requests',b'Rate limited',[('Retry-After','60')])
        if path=='/healthz' and method in ('GET','HEAD'):return simple('200 OK',b'OK')
        if self.mode=='research' and path.rstrip('/')=='/login' and method=='POST' and not self.allowed('login',8,60):return simple('429 Too Many Requests',b'Rate limited',[('Retry-After','60')])
        return self.app(environ,send)

def create():
    mode=os.environ['QMONITOR_MODE'];port=int(os.environ['QMONITOR_PORT']);root=Path(os.environ['QMONITOR_INSTANCE'])
    if mode not in ('public','research','demo') or port!={'public':55554,'research':55555,'demo':55556}[mode]:raise ValueError('Perfil local inválido')
    if os.environ.get('QMONITOR_PUBLIC_FILE'):raise ValueError('Override de publicación no permitido')
    if mode=='public':check_public(root)
    elif mode=='research':
        directory(root)
        if root.resolve()!=(ROOT/'instance').resolve():raise ValueError('Instancia research inesperada')
    else:
        if root.resolve().is_relative_to((ROOT/'instance').resolve()):raise ValueError('Demo debe usar instancia separada')
    os.environ['QMONITOR_ENABLE_AI']='0'
    from .web import create_app
    app=create_app();app.config.update(SESSION_COOKIE_NAME='qmonitor_'+mode,MAX_FORM_MEMORY_SIZE=500_000,MAX_FORM_PARTS=100)
    return Guard(app,mode,port)
