import os, secrets, hmac, sqlite3
from pathlib import Path
from flask import Flask, render_template, request, redirect, url_for, session, abort, flash, Response
from werkzeug.security import generate_password_hash, check_password_hash
from . import core, collect, science, monitor, attestation
from .demo import seed

def create_app():
    if os.environ.get('QMONITOR_MODE')=='public':
        from .public_web import create_public_app
        return create_public_app()
    app=Flask(__name__,instance_relative_config=True)
    root=Path(os.environ.get('QMONITOR_INSTANCE',app.instance_path)); root.mkdir(parents=True,exist_ok=True,mode=0o700)
    demo=os.environ.get('QMONITOR_MODE','demo')=='demo'
    if os.environ.get('QMONITOR_MODE','demo') not in ('demo','research'): raise RuntimeError('Modo inválido')
    path=root/('demo.sqlite3' if demo else 'research.sqlite3')
    secret=root/'session.key'; auth=root/'admin.hash'
    if not secret.exists():
        try:
            with secret.open('x') as f: os.chmod(secret,0o600); f.write(secrets.token_hex(48))
        except FileExistsError: pass
    app.config.update(SECRET_KEY=secret.read_text().strip(),MAX_CONTENT_LENGTH=4_100_000,SESSION_COOKIE_HTTPONLY=True,SESSION_COOKIE_SAMESITE='Strict',SESSION_COOKIE_SECURE=os.environ.get('QMONITOR_HTTPS')=='1')
    with core.managed_connect(path) as db:
        core.init(db)
        collect.init(db)
        science.init(db)
        monitor.init(db)
        if demo: seed(db)
    def dbopen(): return core.managed_connect(path)
    def selected_filters():
        c=request.args.get('country',''); s=request.args.get('sector',''); region=request.args.get('region','')
        if (c and c not in core.ISO_COUNTRIES) or (s and s not in core.SECTORS) or (region and region not in core.REGIONS): abort(400)
        return c,s,region
    def world_paths():
        import json
        return json.loads((Path(app.static_folder)/'world_paths.json').read_text(encoding='utf-8'))
    @app.context_processor
    def globals_():
        with dbopen() as db: codes=[r[0] for r in db.execute('SELECT DISTINCT country FROM institutions WHERE enabled=1 ORDER BY country')]
        return {'demo':demo,'countries':core.ISO_COUNTRIES,'country_options':{c:core.ISO_COUNTRIES.get(c,c) for c in codes},'regions':core.REGIONS,'sectors':core.SECTORS,'buckets':core.BUCKETS,'csrf':session.setdefault('csrf',secrets.token_urlsafe(32))}
    @app.before_request
    def guard():
        if request.method=='POST' and not hmac.compare_digest(session.get('csrf',''),request.form.get('csrf','')): abort(400,'CSRF inválido')
        if request.method=='POST' and not session.get('csrf'): abort(400)
        if request.endpoint not in ('login','static') and not demo and not session.get('admin'): return redirect(url_for('login'))
        if demo and request.method=='POST' and request.endpoint not in ('login','logout'): abort(403,'Demo de solo lectura')
    @app.after_request
    def headers(r):
        r.headers['Content-Security-Policy']="default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
        r.headers['X-Content-Type-Options']='nosniff'; r.headers['Referrer-Policy']='no-referrer'; r.headers['Cache-Control']='no-store'; return r
    @app.route('/login',methods=['GET','POST'])
    def login():
        if demo: return redirect(url_for('index'))
        if request.method=='POST':
            if auth.exists() and check_password_hash(auth.read_text().strip(),request.form.get('password','')):
                session.clear(); session['admin']=True; session['csrf']=secrets.token_urlsafe(32); return redirect(url_for('index'))
            flash('Credenciales inválidas o administrador aún no creado.','error')
        return render_template('login.html')
    @app.post('/logout')
    def logout(): session.clear(); return redirect(url_for('login'))
    @app.get('/')
    def index():
        c,s,region=selected_filters()
        with dbopen() as db: m=core.metrics(db,c,s,region=region); whole=core.metrics(db); hist=[dict(x) for x in db.execute('SELECT created_at,as_of,payload,digest FROM snapshots ORDER BY id DESC LIMIT 24')][::-1]
        import json
        hist=[{'date':x['as_of'],'rate':json.loads(x['payload'])['summary']['rate'],'digest':x['digest']} for x in hist]
        pilot=None; pilot_error=False
        if not demo:
            from . import public_pilot_science
            try:
                pilot=public_pilot_science.dashboard(root,Path(__file__).resolve().parents[1]/'examples'/'institutions.csv',c,s,region)
            except (ValueError,OSError,TypeError,KeyError,AttributeError,OverflowError,RecursionError,sqlite3.Error):
                pilot_error=True
        if not demo and request.args.get('view') != 'legacy':
            from . import cryptographic_dashboard as cd
            query=request.args.get('q','')[:200]
            try: page=max(1,int(request.args.get('page','1')))
            except ValueError: abort(400)
            entries=cd.matching(pilot.get('entries',[]),query) if pilot else []
            pages=max(1,(len(entries)+24)//25);page=min(page,pages)
            return render_template('cryptographic_dashboard.html',c=c,s=s,region=region,paths=world_paths(),pilot=pilot,pilot_error=pilot_error,query=query,entries=entries[(page-1)*25:page*25],matches=len(entries),page=page,pages=pages)
        return render_template('dashboard.html',m=m,whole=whole,c=c,s=s,region=region,hist=hist,paths=world_paths(),pilot=pilot,pilot_error=pilot_error)
    @app.get('/verified-tls/export.csv')
    def verified_tls_export():
        if demo: abort(403)
        from . import public_pilot_science, cryptographic_dashboard as cd
        c,s,region=selected_filters()
        try:
            pilot=public_pilot_science.dashboard(root,Path(__file__).resolve().parents[1]/'examples'/'institutions.csv',c,s,region)
            data=cd.export_csv(pilot)
        except (ValueError,OSError,TypeError,KeyError,AttributeError,OverflowError,RecursionError,sqlite3.Error): abort(503)
        return Response(data,content_type='text/csv; charset=utf-8',headers={'Content-Disposition':'attachment; filename="qmonitor-private-verified-tls.csv"'})
    @app.route('/scientific-reporting',methods=['GET','POST'])
    def scientific_reporting_center():
        if demo: abort(403)
        from . import scientific_reporting as sr
        if request.method=='POST':
            try:
                days=int(request.form.get('days','30'))
                ident=sr.create(root,Path(__file__).resolve().parents[1]/'examples'/'institutions.csv',days)
            except (ValueError,OSError,TypeError,KeyError,AttributeError,OverflowError,RecursionError,sqlite3.Error):
                flash('No se pudo generar el informe privado; revisar por CLI.','error')
                return redirect(url_for('scientific_reporting_center'))
            return redirect(url_for('scientific_reporting_center',id=ident))
        ident=request.args.get('id',''); info=None
        if ident:
            try: info,_=sr.read(root,ident)
            except (ValueError,OSError,TypeError,KeyError,AttributeError,OverflowError,RecursionError): abort(404)
        return render_template('scientific_reporting.html',ident=ident,info=info)
    @app.get('/scientific-reporting/<ident>/<fmt>')
    def scientific_reporting_export(ident,fmt):
        if demo: abort(403)
        from . import scientific_reporting as sr
        if fmt not in ('json','csv','html'): abort(404)
        try: raw=sr.export(root,ident,fmt)
        except (ValueError,OSError,TypeError,KeyError,AttributeError,OverflowError,RecursionError): abort(404)
        r=Response(raw,content_type={'json':'application/json','csv':'text/csv; charset=utf-8','html':'text/html; charset=utf-8'}[fmt])
        if fmt!='html':r.headers['Content-Disposition']=f'attachment; filename="qmonitor-private-{ident}.{fmt}"'
        return r
    @app.get('/global-intelligence')
    def global_intelligence_center():
        if demo: abort(403)
        from . import global_intelligence as gi
        c,s,region=selected_filters()
        source=request.args.get('source','native');metric=request.args.get('metric','exchange')
        try:
            days=int(request.args.get('days','30'));gi.validate(source,metric,days,c,region,s)
        except (ValueError,TypeError): abort(400)
        try:
            info=gi.load(root,Path(__file__).resolve().parents[1]/'examples'/'institutions.csv',source,metric,days,c,region,s);error=''
        except (ValueError,OSError,TypeError,KeyError,AttributeError,OverflowError,RecursionError,sqlite3.Error):
            info=None;error='Catálogo, histórico o registro de proveedores no disponible; revisar por CLI.'
        return render_template('global_intelligence.html',info=info,error=error,paths=world_paths(),source=source,metric=metric,days=days,c=c,s=s,region=region)
    @app.get('/scientific-integration')
    def scientific_integration_center():
        if demo: abort(403)
        from . import scientific_integration
        try:
            info=scientific_integration.load(root,Path(__file__).resolve().parents[1]/'examples'/'institutions.csv');error=''
        except (ValueError,OSError,TypeError,KeyError,AttributeError,OverflowError,RecursionError,sqlite3.Error):
            info=None;error='Integración no disponible; revisar por CLI.'
        return render_template('scientific_integration.html',info=info,error=error)
    @app.get('/continuous-monitor')
    def continuous_monitor_center():
        if demo: abort(403)
        from . import continuous_monitor
        try: info=continuous_monitor.status(root);error=''
        except (ValueError,OSError,TypeError,KeyError,sqlite3.Error): info=None;error='Estado de monitoreo inválido; revisar por CLI.'
        return render_template('continuous_monitor.html',info=info,error=error)
    @app.get('/document-acquisition')
    def document_acquisition_center():
        if demo: abort(403)
        from . import document_acquisition
        try: info=document_acquisition.status(root);error=''
        except (ValueError,OSError,TypeError): info=None;error='Archivo documental inválido; revisar por CLI.'
        return render_template('document_acquisition.html',info=info,error=error)
    @app.get('/deterministic')
    def deterministic_center():
        if demo: abort(403)
        from . import deterministic, feed_acquisition
        try: feeds=feed_acquisition.status(root)
        except (ValueError,TypeError,OSError): feeds={'error':'Configuración inválida; revisar por CLI.'}
        return render_template('deterministic.html',info=deterministic.status(root),feeds=feeds)
    @app.get('/native-ledger')
    def native_ledger_center():
        if demo: abort(403)
        from . import native_ledger
        try: info=native_ledger.overview(root/'native-ledger'); error=''
        except (ValueError,OSError): info=None;error='Almacén inválido; revisar por CLI.'
        return render_template('native_ledger.html',info=info,error=error)
    @app.get('/daily-monitor')
    def daily_monitor_center():
        if demo: abort(403)
        from . import daily_monitor
        try: info=daily_monitor.status(root); error=''
        except (ValueError,OSError,KeyError,TypeError): info=None;error='Registro de monitoreo inválido; revisar por CLI.'
        return render_template('daily_monitor.html',info=info,error=error)
    @app.get('/dependency-science')
    def dependency_science_center():
        if demo: abort(403)
        from . import dependency_science
        try:
            rp,pin=dependency_science.configured_registry(root)
            info=dependency_science.load(root,Path(__file__).resolve().parents[1]/'examples'/'institutions.csv',registry_path=rp,expected_registry_sha256=pin);error=''
        except (ValueError,OSError,TypeError,KeyError,AttributeError,OverflowError,RecursionError):
            info=None;error='Catálogo, histórico o registro de proveedores inválido; revisar por CLI.'
        return render_template('dependency_science.html',info=info,error=error)
    @app.get('/temporal-science')
    def temporal_science_center():
        if demo: abort(403)
        from . import temporal_science
        try:
            info=temporal_science.load(root,Path(__file__).resolve().parents[1]/'examples'/'institutions.csv');error=''
        except (ValueError,OSError,TypeError,KeyError,AttributeError,OverflowError,RecursionError):
            info=None;error='Catálogo o histórico no disponible; revisar por CLI.'
        return render_template('temporal_science.html',info=info,error=error)
    @app.get('/advanced-science')
    def advanced_science_center():
        if demo: abort(403)
        from . import advanced_science
        try:
            info=advanced_science.load(root,Path(__file__).resolve().parents[1]/'examples'/'institutions.csv');error=''
        except (ValueError,OSError,TypeError,KeyError,AttributeError,OverflowError,RecursionError):
            info=None;error='Catálogo o histórico no disponible; revisar por CLI.'
        return render_template('advanced_science.html',info=info,error=error)
    @app.get('/campaign-readiness')
    def campaign_readiness():
        if demo: abort(403)
        from . import campaign, native_ledger, campaign_evidence
        try:
            cat=campaign.catalogue(attestation.read_limited(Path(__file__).resolve().parents[1]/'examples'/'institutions.csv',campaign.MAX_CSV))
            info=campaign.summarize(cat,native_ledger.history(root/'native-ledger',root/'attestation'));info['imported']=campaign_evidence.status(root,cat);error=''
        except (ValueError,OSError,TypeError,KeyError,OverflowError,RecursionError):
            info=None;error='Catálogo o histórico no disponible; revisar por CLI.'
        return render_template('campaign_readiness.html',info=info,error=error)
    @app.get('/ai-research')
    def ai_research_center():
        if demo: abort(403)
        from . import ai_research
        return render_template('ai_research.html',info=ai_research.status(root))
    @app.get('/registry')
    def registry():
        c,s,region=selected_filters()
        with dbopen() as db: rows=core.metrics(db,c,s,region=region)['institutions']
        return render_template('registry.html',rows=rows,c=c,s=s,region=region)
    @app.get('/evidence')
    def evidence():
        page=max(1,request.args.get('page',1,type=int)); k=request.args.get('institution','')
        with dbopen() as db:
            rows=db.execute('''SELECT e.*,coalesce(r.decision,'PENDING') decision,r.reason,r.reviewer FROM evidence e LEFT JOIN reviews r ON r.id=(SELECT max(id) FROM reviews WHERE evidence_id=e.id) WHERE (?='' OR e.institution_id=?) ORDER BY e.id DESC LIMIT 51 OFFSET ?''',(k,k,(page-1)*50)).fetchall()
        return render_template('evidence.html',rows=rows[:50],more=len(rows)>50,page=page,k=k)
    @app.post('/import/<kind>')
    def import_csv(kind):
        if kind not in ('registry','evidence'): abort(404)
        try:
            raw=request.files['file'].read();
            if b'SYNTHETIC://' in raw or b'DEMO-' in raw: raise ValueError('Datos demo prohibidos en investigación')
            with dbopen() as db: result=(monitor.import_registry(db,raw,request.form.get('allow_shared')=='yes') if kind=='registry' else core.import_evidence(db,raw))
            flash(f'Importación completada: {result}. Evidencias nuevas requieren revisión.','ok')
        except (ValueError,UnicodeError,sqlite3.Error,KeyError) as e: flash('Importación rechazada: '+str(e),'error')
        return redirect(url_for(kind))
    @app.post('/review/<int:eid>')
    def review(eid):
        try:
            with dbopen() as db: core.review(db,eid,request.form.get('decision',''),'local-admin',request.form.get('reason',''))
            flash('Revisión registrada.','ok')
        except ValueError as e: flash(str(e),'error')
        return redirect(url_for('evidence'))
    @app.post('/snapshot')
    def take_snapshot():
        with dbopen() as db: d=core.snapshot(db)
        flash('Snapshot creado: '+d[:16],'ok'); return redirect(url_for('index'))
    @app.get('/export')
    def export():
        if demo: abort(403)
        with dbopen() as db: payload=core.export_aggregate(db)
        return Response(payload,mimetype='text/csv',headers={'Content-Disposition':'attachment; filename=aggregate_DRAFT.csv'})
    @app.get('/acquisition')
    def acquisition():
        error=''; sources=[]
        try:
            policy=collect.load_policy(root)
            for name,kind in collect.KINDS.items():
                approved=[]
                with dbopen() as db: codes=[r[0] for r in db.execute('SELECT DISTINCT country FROM institutions WHERE enabled=1')]
                for country in codes:
                    try: collect.permit(policy,name,country); approved.append(country)
                    except (ValueError,TypeError): pass
                sources.append({'name':name,'kind':kind,'approved':[] if demo else approved})
        except (ValueError,TypeError,OSError) as exc: error='Configuración inválida; fuentes bloqueadas.'
        with dbopen() as db:
            runs=db.execute('SELECT * FROM collection_runs ORDER BY id DESC LIMIT 100').fetchall()
            pending=db.execute("SELECT count(*) FROM evidence e WHERE NOT EXISTS (SELECT 1 FROM reviews r WHERE r.evidence_id=e.id)").fetchone()[0]
        return render_template('acquisition.html',sources=sources,runs=runs,pending=pending,error=error)
    @app.get('/intelligence')
    def intelligence():
        c,s,region=selected_filters()
        with dbopen() as db: result=science.analyze(db,c,s,region=region)
        return render_template('intelligence.html',r=result,c=c,s=s,region=region)
    @app.get('/institution/<k>')
    def institution(k):
        with dbopen() as db:
            r=science.analyze(db); profile=r['profiles'].get(k)
        if not profile: abort(404)
        return render_template('institution.html',p=profile,as_of=r['as_of'])
    @app.get('/attribution')
    def attribution():
        with dbopen() as db:
            r=science.analyze(db)
            assertions=db.execute("""SELECT a.*,e.institution_id,e.service,e.function,coalesce(r.decision,'PENDING') decision,r.reason FROM provider_assertions a JOIN evidence e ON e.digest=a.evidence_digest LEFT JOIN provider_reviews r ON r.id=(SELECT max(id) FROM provider_reviews WHERE assertion_id=a.id) ORDER BY a.id DESC LIMIT 100""").fetchall()
        return render_template('attribution.html',r=r,assertions=assertions)
    @app.post('/attribution/<int:aid>/review')
    def review_attribution(aid):
        try:
            with dbopen() as db: science.provider_review(db,aid,request.form.get('decision',''),request.form.get('reason',''))
            flash('Revisión de atribución registrada.','ok')
        except ValueError as e: flash(str(e),'error')
        return redirect(url_for('attribution'))
    @app.get('/geography')
    def geography():
        c,s,region=selected_filters()
        with dbopen() as db: m=core.metrics(db,c,s,region=region)
        return render_template('geography.html',paths=world_paths(),m=m,c=c,s=s,region=region)
    @app.get('/monitoring')
    def monitoring():
        with dbopen() as db:
            jobs=db.execute('SELECT id,created_at,source,institution_id,status,input_digest,policy_digest,started_at,finished_at,result FROM monitor_jobs ORDER BY id DESC LIMIT 100').fetchall()
            counts=dict(db.execute('SELECT status,count(*) FROM monitor_jobs GROUP BY status').fetchall())
            history=monitor.history(db)
            institutions=db.execute('SELECT id,name FROM institutions WHERE enabled=1 ORDER BY name').fetchall() if not demo else []
        return render_template('monitoring.html',jobs=jobs,counts=counts,history=history,institutions=institutions,local_sources=sorted(monitor.LOCAL_SOURCES))
    @app.post('/monitoring/enqueue')
    def monitor_enqueue():
        try:
            with dbopen() as db:
                r=monitor.enqueue(db,root,request.form.get('source',''),request.form.get('institution',''),request.files['file'].read(),request.form.get('source_ref',''),request.form.get('observed_on',''))
            flash(f"Trabajo {r['id']}: {r['status']} (duplicado: {r['duplicate']}).",'ok')
        except (ValueError,TypeError,KeyError,AttributeError,OSError,sqlite3.Error) as e: flash('Carga rechazada: '+str(e),'error')
        return redirect(url_for('monitoring'))
    @app.post('/monitoring/snapshot')
    def monitor_snapshot():
        try:
            with dbopen() as db: h=monitor.capture(db)
            flash('Snapshot longitudinal: '+h[:16],'ok')
        except (ValueError,sqlite3.Error) as e: flash(str(e),'error')
        return redirect(url_for('monitoring'))
    @app.get('/monitoring/export')
    def monitor_export():
        if demo: abort(403)
        import json
        try:
            with dbopen() as db: obj=monitor.draft_export(db)
        except ValueError as e: abort(400,str(e))
        return Response(json.dumps(obj,ensure_ascii=False,indent=2),mimetype='application/json',headers={'Content-Disposition':'attachment; filename=longitudinal_PRIVATE_DRAFT.json'})
    @app.post('/registry/preview')
    def registry_preview():
        try:
            with dbopen() as db: preview=monitor.registry_preview(db,request.files['file'].read())
            return render_template('registry_preview.html',p=preview)
        except (ValueError,TypeError,KeyError,UnicodeError,sqlite3.Error) as e: flash('Validación rechazada: '+str(e),'error'); return redirect(url_for('registry'))
    @app.get('/attestation')
    def attestation_center():
        error=''; info={'active':None,'keys':{},'bundles':0}; snapshots=[]; records=[]
        if not demo:
            try: info=attestation.overview(root/'attestation')
            except (ValueError,OSError,TypeError,KeyError): error='Almacén de atestación inválido; revisar por CLI.'
            with dbopen() as db:
                snapshots=db.execute('SELECT id,as_of,digest FROM monitor_snapshots ORDER BY id DESC LIMIT 30').fetchall()
                records=db.execute("SELECT e.id,e.digest,e.observed_on FROM evidence e JOIN reviews r ON r.id=(SELECT max(id) FROM reviews WHERE evidence_id=e.id) WHERE r.decision='APPROVED' ORDER BY e.id DESC LIMIT 30").fetchall()
        return render_template('attestation.html',info=info,error=error,snapshots=snapshots,records=records)
    @app.get('/methodology')
    def methodology(): return render_template('methodology.html')
    return app
