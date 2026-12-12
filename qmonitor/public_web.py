"""Public read-only Flask application. Never opens private SQLite databases or sessions."""
from pathlib import Path
import json, os
from flask import Flask, abort, request, render_template, send_from_directory, jsonify
from . import core, publication, public_evidence as pe, open_data as od, science_release as sr

def create_public_app():
    app=Flask(__name__,static_folder=None,template_folder='templates')
    assets=Path(__file__).parent/'static'
    paths=json.loads((assets/'world_paths.json').read_text(encoding='utf-8'))
    path=publication.release_path()
    @app.before_request
    def guard():
        if request.method not in ('GET','HEAD'): abort(405)
    @app.after_request
    def headers(r):
        r.headers['Content-Security-Policy']="default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
        r.headers['X-Content-Type-Options']='nosniff';r.headers['Referrer-Policy']='no-referrer';r.headers['Cache-Control']='no-store';return r
    @app.get('/static/<filename>')
    def static(filename):
        if filename not in ('style.css','ui.js'): abort(404)
        return send_from_directory(assets,filename)
    def release():
        try: return publication.load(path),None
        except FileNotFoundError: return None,'Todavía no hay un catálogo autorizado para publicación.'
        except (ValueError,TypeError,KeyError,OSError,OverflowError,RecursionError): return None,'Publicación no disponible: validación de integridad fallida.'
    @app.get('/intelligence')
    @app.get('/geography')
    @app.get('/')
    def index():
        c=request.args.get('country','');s=request.args.get('sector','');region=request.args.get('region','')
        if (c and c not in core.ISO_COUNTRIES) or (s and s not in core.SECTORS) or (region and region not in core.REGIONS): abort(400)
        obj,error=release();whole=publication.coverage(obj); m=publication.coverage(obj,c,s,region)
        return render_template('public_dashboard.html',obj=obj,error=error,m=m,whole=whole,c=c,s=s,region=region,paths=paths,countries=core.ISO_COUNTRIES,country_options={k:core.ISO_COUNTRIES[k] for k in whole['countries']},regions=core.REGIONS,sectors=core.SECTORS)
    evidence_path=pe.release_path()
    trusted_pin=os.environ.get(pe.PIN_ENV,'')
    def public_evidence():
        try: return pe.load(evidence_path,trusted_pin),None
        except FileNotFoundError: return None,'Todavía no hay evidencia piloto aprobada para publicación.'
        except Exception: return None,'Evidencia no disponible: falta confianza configurada o falló la verificación.'
    @app.get('/native-evidence')
    def native_evidence():
        e,error=public_evidence()
        return render_template('public_native_evidence.html',e=e,error=error), (200 if e or not evidence_path.exists() else 503)
    @app.get('/native-evidence.json')
    def native_evidence_json():
        e,error=public_evidence()
        if e is None: abort(503)
        return app.response_class(pe.a.canonical(e),mimetype='application/json',headers={'Content-Disposition':'attachment; filename="native-evidence.json"'})
    @app.get('/native-evidence-key.pem')
    def native_evidence_key():
        e,error=public_evidence()
        if e is None: abort(503)
        return app.response_class(pe.a.unb64(e['public_key_b64']),mimetype='application/x-pem-file',headers={'Content-Disposition':'attachment; filename="native-evidence-key.pem"'})
    @app.get('/methodology')
    def methodology(): return render_template('public_methodology.html')
    @app.get('/attestation')
    def attestation(): return render_template('public_attestation.html')
    @app.get('/data.json')
    def data():
        obj,error=release()
        if obj is None: abort(503)
        return jsonify(obj)
    dataset_path=od.path(pe.instance_path())
    dataset_pin=os.environ.get(od.PIN_ENV,'')
    def dataset():
        try: return od.load(dataset_path,dataset_pin)
        except Exception: return None  # fail closed; no private details in HTTP response
    science_path=sr.path(pe.instance_path())
    def science(base):
        if base is None: return None
        try:
            e=sr.load(science_path,dataset_pin)
            return e if sr.matches(e,base) else None
        except Exception: return None
    @app.get('/api/v1/science.json')
    def api_science():
        e=science(dataset())
        if e is None: return jsonify({'error':'SIGNED_SCIENCE_UNAVAILABLE'}),503
        return app.response_class(od.a.canonical(e),mimetype='application/json',headers={'Content-Disposition':'attachment; filename="science-release.json"'})
    @app.get('/api/v1/science.csv')
    def api_science_csv():
        e=science(dataset())
        if e is None: return jsonify({'error':'SIGNED_SCIENCE_UNAVAILABLE'}),503
        return app.response_class(sr.csv_bytes(e['dataset']['content']),mimetype='text/csv',headers={'Content-Disposition':'attachment; filename="science-release.csv"','X-Dataset-Version':e['version_id']})
    @app.get('/open-data')
    def open_data_page():
        e=dataset()
        return render_template('public_open_data.html',e=e,science=science(e))
    @app.get('/api/v1')
    def api_index():
        return jsonify({'schema':'Q-MONITOR-314/api/1','scope':'CATALOGUE_AGGREGATES_ONLY','routes':{'dataset':'/api/v1/dataset.json','csv':'/api/v1/dataset.csv','public_key':'/api/v1/key.pem','indicators':'/api/v1/indicators','pilot':'/native-evidence.json','science':'/api/v1/science.json','science_csv':'/api/v1/science.csv'},'pqc_statistics_status':'SEPARATE_SIGNED_SCIENCE_RELEASE' if science(dataset()) else 'NOT_INCLUDED_IN_RELEASE'})
    @app.get('/api/v1/dataset.json')
    def api_dataset():
        e=dataset()
        if e is None: return jsonify({'error':'SIGNED_DATASET_UNAVAILABLE'}),503
        return app.response_class(od.a.canonical(e),mimetype='application/json',headers={'Content-Disposition':'attachment; filename="open-data.json"'})
    @app.get('/api/v1/dataset.csv')
    def api_csv():
        e=dataset()
        if e is None: return jsonify({'error':'SIGNED_DATASET_UNAVAILABLE'}),503
        return app.response_class(od.csv_bytes(e['dataset']['catalogue']),mimetype='text/csv',headers={'Content-Disposition':'attachment; filename="open-data.csv"','X-Dataset-Version':e['version_id']})
    @app.get('/api/v1/key.pem')
    def api_key():
        e=dataset()
        if e is None: return jsonify({'error':'SIGNED_DATASET_UNAVAILABLE'}),503
        return app.response_class(od.a.unb64(e['public_key_b64']),mimetype='application/x-pem-file',headers={'Content-Disposition':'attachment; filename="open-data-key.pem"'})
    @app.get('/api/v1/indicators')
    def api_indicators():
        args=request.args
        if any(k not in ('country','sector','region','industry') or len(args.getlist(k))!=1 for k in args) or ('sector' in args and 'industry' in args): return jsonify({'error':'INVALID_FILTER'}),400
        c=args.get('country','');s=args.get('sector',args.get('industry',''));region=args.get('region','')
        if (c and c not in core.ISO_COUNTRIES) or (s and s not in core.SECTORS) or (region and region not in core.REGIONS): return jsonify({'error':'INVALID_FILTER'}),400
        e=dataset()
        if e is None: return jsonify({'error':'SIGNED_DATASET_UNAVAILABLE'}),503
        result=od.indicators(e,c,s,region)
        approved=science(e)
        if approved is not None:
            result['pqc_statistics_status']='SOURCE_SEPARATED_SCIENCE_RELEASE'
            result['scientific_statistics']=sr.indicators(approved,c,s,region)
        return jsonify(result)
    return app
