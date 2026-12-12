"""Bounded offline processing cycles; no network, publication or automatic approval."""
import argparse
import json
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path
from . import core, collect, science, monitor, daily_monitor

INTERVAL = timedelta(hours=1)
MAX_JOBS = 20


def init(db):
    db.execute('''CREATE TABLE IF NOT EXISTS continuous_runs(
        id INTEGER PRIMARY KEY, started_at TEXT NOT NULL, finished_at TEXT,
        state TEXT NOT NULL, processed INTEGER NOT NULL DEFAULT 0,
        snapshot TEXT, error_type TEXT)''')
    db.commit()


def now():
    return datetime.now(timezone.utc)


def recover(db):
    # Caller holds the same worker lock as all supported offline workers.
    # Imports may have committed before a crash: never replay automatically.
    with db:
        runs=db.execute("UPDATE continuous_runs SET state='INTERRUPTED',finished_at=? WHERE state='RUNNING'",(core.utc(),)).rowcount
        jobs=db.execute("UPDATE monitor_jobs SET status='INTERRUPTED',finished_at=?,result=? WHERE status='RUNNING'",(core.utc(),json.dumps({'reason':'Worker exited before completion; inspect ledger; no automatic replay'}))).rowcount
    return {'runs':runs,'jobs':jobs}


def tick(root, limit=MAX_JOBS, enabled=False):
    if not enabled: raise ValueError('Habilitación explícita del ciclo offline requerida')
    if type(limit) is not int or not 1<=limit<=MAX_JOBS: raise ValueError('Límite entre 1 y 20')
    root=Path(root)
    if not (root/'research.sqlite3').is_file(): raise ValueError('Base research inexistente; inicializar primero')
    with monitor.worker_lock(root), core.managed_connect(root/'research.sqlite3') as db:
        core.init(db); collect.init(db); science.init(db); monitor.init(db); monitor.check_research(db); init(db)
        recovered=recover(db)
        current=now(); last=db.execute('SELECT started_at FROM continuous_runs ORDER BY id DESC LIMIT 1').fetchone()
        if last and current-datetime.fromisoformat(last['started_at'])<INTERVAL:
            return {'state':'NOT_DUE','recovered':recovered,'llm_calls':0,'network_calls':0}
        with db:
            rid=db.execute("INSERT INTO continuous_runs(started_at,state) VALUES(?,'RUNNING')",(current.isoformat(),)).lastrowid
        processed=0; snapshot=None
        try:
            for _ in range(limit):
                job=monitor._process_one(db,root)
                if job is None: break
                processed+=1
                with db: db.execute('UPDATE continuous_runs SET processed=? WHERE id=?',(processed,rid))
            if db.execute('SELECT 1 FROM institutions WHERE enabled=1').fetchone(): snapshot=monitor.capture(db)
            with db: db.execute("UPDATE continuous_runs SET state='COMPLETED',finished_at=?,snapshot=? WHERE id=?",(core.utc(),snapshot,rid))
        except Exception as exc:
            with db: db.execute("UPDATE continuous_runs SET state='FAILED',finished_at=?,error_type=? WHERE id=?",(core.utc(),type(exc).__name__,rid))
            raise
        return {'state':'COMPLETED','id':rid,'processed':processed,'snapshot':snapshot,'recovered':recovered,'llm_calls':0,'network_calls':0}


def status(root):
    root=Path(root); path=root/'research.sqlite3'
    result={'research_db_present':path.is_file(),'runs':{},'queue':{},'recent':[], 'native_periodic':daily_monitor.status(root),'llm_calls':0,'network_calls':0,'publication_enabled':False}
    if not path.is_file(): return result
    # Read-only: do not create tables, a database, or scheduler plans from status.
    from contextlib import closing
    import sqlite3
    with closing(sqlite3.connect(path.resolve().as_uri()+'?mode=ro',uri=True)) as db:
        db.row_factory=sqlite3.Row
        tables={r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if 'institutions' in tables: monitor.check_research(db)
        if 'monitor_jobs' in tables: result['queue']=dict(db.execute('SELECT status,count(*) FROM monitor_jobs GROUP BY status'))
        if 'continuous_runs' in tables:
            result['runs']=dict(db.execute('SELECT state,count(*) FROM continuous_runs GROUP BY state'))
            result['recent']=[dict(r) for r in db.execute('SELECT * FROM continuous_runs ORDER BY id DESC LIMIT 20')]
    return result


def main():
    p=argparse.ArgumentParser(description=__doc__); sub=p.add_subparsers(dest='cmd',required=True)
    sub.add_parser('status'); q=sub.add_parser('tick'); q.add_argument('--limit',type=int,default=MAX_JOBS);q.add_argument('--confirm-offline',action='store_true')
    v=p.parse_args()
    try:
        if os.environ.get('QMONITOR_MODE','research')!='research':raise ValueError('Solo modo research')
        root=Path(os.environ.get('QMONITOR_INSTANCE',collect.ROOT/'instance'))
        result=status(root) if v.cmd=='status' else tick(root,v.limit,v.confirm_offline)
        print(json.dumps(result,ensure_ascii=False,indent=2))
    except Exception as e: p.exit(1,f'Operación rechazada: {e}\n')

if __name__=='__main__':main()
