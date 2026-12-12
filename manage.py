#!/usr/bin/env python3
import argparse, getpass, os
from pathlib import Path
from werkzeug.security import generate_password_hash
from qmonitor.web import create_app

def main():
    p=argparse.ArgumentParser(); p.add_argument('command',choices=['run','create-admin']); p.add_argument('--mode',choices=['demo','research','public'],default='demo'); p.add_argument('--port',type=int,default=55554); a=p.parse_args(); os.environ['QMONITOR_MODE']=a.mode
    if a.command=='create-admin':
        path=Path(os.environ.get('QMONITOR_INSTANCE',Path(__file__).resolve().parent/'instance')); path.mkdir(exist_ok=True,parents=True,mode=0o700)
        password=getpass.getpass('Contraseña local (mínimo 14 caracteres): ')
        if len(password)<14 or password!=getpass.getpass('Repetir: '): p.error('Contraseña inválida')
        f=path/'admin.hash'; fd=os.open(f,os.O_WRONLY|os.O_CREAT|os.O_TRUNC,0o600)
        with os.fdopen(fd,'w') as out: out.write(generate_password_hash(password))
        print('Administrador local configurado.'); return
    create_app().run(host='127.0.0.1',port=a.port,debug=False,use_reloader=False)
if __name__=='__main__': main()
