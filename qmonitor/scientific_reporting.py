"""Private, offline, content-addressed scientific reports. Not publication approval."""
import argparse
import csv
import io
import os
import sqlite3
from contextlib import closing
from html import escape
from pathlib import Path
from . import (advanced_science as s, attestation as a, campaign as c,
               campaign_evidence as e, native_ledger as l, temporal_science as t,
               dependency_science as d, scientific_integration as i, monitor)

SCHEMA = 'qmonitor-scientific-report-v1'
LIMIT = 8_000_000
METRICS = {'MCI_exchange':'MCI · intercambio', 'MCI_authentication':'MCI · autenticación',
           'PQAI_exchange_observed':'PQAI · intercambio híbrido',
           'PQAI_authentication_observed':'PQAI · autenticación ML-DSA',
           'PQAG_hybrid_with_classical_auth':'PQAG · brecha de autenticación'}
LIMITATIONS = ['PRIVATE_NOT_APPROVED_FOR_PUBLICATION','DESCRIPTIVE_NONPROBABILITY_SAMPLE',
               'ENDPOINT_NOT_INSTITUTION','IMPORTED_ASSERTIONS_NOT_NATIVE_CAPTURE',
               'NO_POOLED_ADOPTION','CURRENT_LOCAL_TRUST_NOT_HISTORICAL_TRUST',
               'NO_TRUSTED_TIMESTAMP','IP_ASSOCIATION_NOT_DEPLOYMENT_ATTRIBUTION',
               'CATALOGUE_STRATA_NOT_ADDITIVE','SEQUENTIAL_READ_NOT_ATOMIC_ACROSS_STORES',
               'SHA256_NOT_SIGNATURE','SAVED_REPORT_NOT_UPDATED_AFTER_EXCLUSION']


def snapshot_series(instance, cut):
    path = instance/'research.sqlite3'
    if not path.exists(): return {'database_present':False,'invalid':0,'rows':[]}
    with closing(sqlite3.connect(path.resolve().as_uri()+'?mode=ro',uri=True)) as db:
        db.row_factory=sqlite3.Row
        monitor.check_research(db)
        rows=db.execute('SELECT * FROM monitor_snapshots ORDER BY id DESC LIMIT 100').fetchall()
    out=[]; invalid=0
    for r in reversed(rows):
        try:
            o=a.parse(r['payload']); created=l.time_value(r['created_at'])
            if created>cut: continue
            if (not a.HEX.fullmatch(r['digest']) or monitor.core.digest(o)!=r['digest']
                or o['cohort_digest']!=r['cohort_digest'] or monitor.core.digest(o['cohort'])!=r['cohort_digest']
                or o['method']!=r['method'] or o['as_of']!=r['as_of']): raise ValueError('snapshot integrity')
            n=o['summary']['n']; unique=o['unique_domains']
            if type(n) is not int or type(unique) is not int or not 0<=unique<=n: raise ValueError('snapshot counts')
            out.append({'created_at':r['created_at'],'as_of':r['as_of'],'method':r['method'],
                        'snapshot_sha256':r['digest'],'cohort_sha256':r['cohort_digest'],
                        'institutions':n,'unique_domains':unique})
        except (ValueError,TypeError,KeyError,AttributeError,OverflowError,RecursionError): invalid+=1
    return {'database_present':True,'invalid':invalid,'rows':out}


def build(instance,csv_path,days=30):
    if type(days) is not int or not 1<=days<=180: raise ValueError('Ventana 1–180 días')
    cat=c.catalogue(a.read_limited(csv_path,c.MAX_CSV)); cut=l.now()
    native=l.history(instance/'native-ledger',instance/'attestation'); imported=e.history(instance,cat)
    rp,pin=d.configured_registry(instance)
    reg=d.registry(a.read_limited(rp,d.LIMIT),pin) if rp is not None else None
    providers=d.compute(cat,d.verified_rows(instance),cut,days,reg)
    quality=i.inventory(cat,native,imported,cut,days); quality['documentary']=i.documentary(instance,cat,cut)
    return {'schema':SCHEMA,'software_version':(Path(__file__).resolve().parents[1]/'VERSION').read_text().strip(),'scope':'PRIVATE_RESEARCH',
            'as_of_utc':l.iso(cut),'window_days':days,'catalogue_sha256':cat['source_sha256'],
            'source_summary_sha256':{'native':a.sha(a.canonical(native)),'imported':a.sha(a.canonical(imported))},
            'adoption':s.compute(cat,native,imported,cut,days),
            'temporal':t.compute(cat,native,imported,cut,days), 'dependency':providers,
            'integration':quality,'snapshot_series':snapshot_series(instance,cut),
            'limitations':LIMITATIONS,'publication_enabled':False,'network_calls':0,'llm_calls':0}


def create(instance,csv_path,days=30):
    report=build(instance,csv_path,days); raw=a.canonical(report)
    if len(raw)>LIMIT: raise ValueError('Informe demasiado grande')
    ident=a.sha(raw); folder=a.private_dir(instance/'scientific-reports')
    with a.locked(folder):
        path=folder/(ident+'.json')
        if path.exists():
            if a.private_read(path,LIMIT)!=raw: raise ValueError('Colisión de informe')
        else:
            if sum(1 for _ in folder.glob('*.json'))>=200: raise ValueError('Límite de 200 informes; archivar manualmente')
            a.write_atomic(path,raw)
    return ident


def read(instance,ident):
    if not isinstance(ident,str) or not a.HEX.fullmatch(ident): raise ValueError('ID inválido')
    raw=a.private_read(a.private_dir(instance/'scientific-reports',False)/(ident+'.json'),LIMIT)
    if a.sha(raw)!=ident: raise ValueError('SHA-256 de informe inválido')
    obj=a.parse(raw)
    if (obj.get('schema')!=SCHEMA or obj.get('scope')!='PRIVATE_RESEARCH' or obj.get('publication_enabled') is not False): raise ValueError('Formato privado inválido')
    return obj,raw


def rows(report):
    for source, v in report['adoption']['sources'].items():
        for dimension,groups in [('overall',{'ALL':v['overall']}),*v['strata'].items()]:
            for group, cell in groups.items():
                for metric in METRICS:
                    q=cell[metric]
                    yield [source,dimension,group,metric,cell['domains'],q['numerator'],q['denominator'],q['percent']]


def csv_bytes(report):
    f=io.StringIO(newline=''); w=csv.writer(f,lineterminator='\n')
    w.writerow(['source','dimension','group','metric','catalogue_domains','numerator','denominator','percent'])
    w.writerows(rows(report)); return f.getvalue().encode('utf-8')


def html_bytes(report, ident):
    h=lambda v: escape(str(v),quote=True)
    def fmt(v): return 'N/D' if v is None else h(v)
    def ratio(q): return ('N/D' if q['percent'] is None else f"{q['percent']:.2f}%")+f" ({q['numerator']}/{q['denominator']})"
    ad=report['adoption']; parts=[f'''<!doctype html><html lang="es"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Q-MONITOR-314 | Informe científico privado</title><style>
body{{font:15px system-ui,sans-serif;color:#262b34;background:#e9edf2;margin:0}} main{{max-width:1100px;margin:24px auto;padding:32px;background:white}} h1{{font-size:32px;color:#263f65}} h2{{color:#263f65;border-bottom:1px solid #a9bbd2;padding-bottom:8px;margin-top:32px}} small,.muted{{color:#566475}} table{{width:100%;border-collapse:collapse;margin:12px 0;font-size:13px}} th,td{{padding:8px;border-bottom:1px solid #d9e0e8;text-align:left;vertical-align:top}} th{{background:#e9edf2}} .bar{{height:9px;background:#dde5ef;width:100%;max-width:240px}} .fill{{height:9px;background:#527eb5}} code{{overflow-wrap:anywhere}} .private{{font-weight:bold;color:#805524}} @media print{{body{{background:white}}main{{margin:0;padding:0;max-width:none}}h2{{break-after:avoid}}tr{{break-inside:avoid}}thead{{display:table-header-group}}.bar,.fill,th{{print-color-adjust:exact;-webkit-print-color-adjust:exact}}}}
</style></head><body><main><small>I-314 S.A. / CRYPTOGRAPHIC RESEARCH DIVISION</small><h1>Q-MONITOR-314 · Informe científico</h1><p class="private">RESEARCH · PRIVADO · NO APROBADO PARA PUBLICACIÓN</p><p>Corte UTC: {h(report['as_of_utc'])} · Ventana: {h(report['window_days'])} días · Fecha local sin sellado temporal independiente.</p><p>Universo: <b>{h(ad['enabled_institutions'])}</b> instituciones · <b>{h(ad['unique_domains'])}</b> dominios únicos. CSV SHA-256: <code>{h(report['catalogue_sha256'])}</code></p><p>Identificador SHA-256 del JSON: <code>{h(ident)}</code>. No es una firma digital.</p><h2>01 / Indicadores descriptivos</h2><p>Los porcentajes de adopción se calculan únicamente sobre observaciones concluyentes; N/D no implica ausencia de PQC. Las fuentes no se combinan.</p>''']
    for source,v in ad['sources'].items():
        parts.append(f'<h3>{h(source)}</h3><table><thead><tr><th>Indicador</th><th>Resultado (n/d)</th><th>Escala 0–100%</th></tr></thead><tbody>')
        for k,label in METRICS.items():
            q=v['overall'][k]; bar='' if q['percent'] is None else f'<div class="bar"><div class="fill" style="width:{max(0,min(100,float(q["percent"]))):.4f}%"></div></div>'
            parts.append(f'<tr><td>{h(label)}</td><td>{h(ratio(q))}</td><td>{bar}</td></tr>')
        parts.append('</tbody></table>')
    parts.append('<h2>02 / Comparación temporal de pares</h2><p>Ventanas consecutivas de igual duración; cambios observados, no migraciones permanentes.</p><table><thead><tr><th>Fuente / dimensión</th><th>Pares concluyentes</th><th>Clásico → PQC</th><th>PQC → clásico</th><th>Cambio neto (pp)</th></tr></thead><tbody>')
    for name, v in report['temporal']['sources'].items():
        for dim,q in v['overall'].items():
            parts.append(f'<tr><td>{h(name)} / {h(dim)}</td><td>{h(q["paired_conclusive"])}</td><td>{h(q["classical_to_pqc"])}</td><td>{h(q["pqc_to_classical"])}</td><td>{fmt(q["net_change_percentage_points"])}</td></tr>')
    parts.append('</tbody></table><h2>03 / Concentración de proveedores</h2><p>Asociación IP únicamente; no demuestra atribución PQC ni cuotas de mercado.</p>')
    dep=report['dependency']['catalogue']; q=dep['all_matched']
    parts.append(f'<p>Cobertura de asociación: {h(ratio(dep["association_coverage"]))} · HHI: {fmt(q["hhi_10000"])} · Shannon (bits): {fmt(q["shannon_bits"])} · Proveedores efectivos: {fmt(q["effective_provider_labels"])}</p>')
    parts.append('<h2>04 / Calidad e integración</h2><table><thead><tr><th>Fuente</th><th>Control</th><th>Recuento</th></tr></thead><tbody>')
    for name,v in report['integration']['sources'].items():
        for k,n in {'records':v['records'],'individually_excluded':v['individually_excluded'],**v['quality']}.items():parts.append(f'<tr><td>{h(name)}</td><td>{h(k)}</td><td>{h(n)}</td></tr>')
    for k,n in report['integration']['documentary']['states'].items():parts.append(f'<tr><td>documentary</td><td>{h(k)}</td><td>{h(n)}</td></tr>')
    parts.append('</tbody></table><h2>05 / Serie histórica de catálogo</h2><p>Hasta 100 snapshots existentes. Solo recuentos; no se mezclan tasas del motor histórico con los indicadores actuales. Los hashes no demuestran autenticidad independiente.</p><table><thead><tr><th>Fecha de registro</th><th>Instituciones</th><th>Dominios</th><th>Snapshot SHA-256</th></tr></thead><tbody>')
    for r in report['snapshot_series']['rows']:parts.append(f'<tr><td>{h(r["created_at"])}</td><td>{h(r["institutions"])}</td><td>{h(r["unique_domains"])}</td><td><code>{h(r["snapshot_sha256"])}</code></td></tr>')
    if not report['snapshot_series']['rows']:parts.append('<tr><td colspan="4">Sin snapshots verificables.</td></tr>')
    parts.append(f'</tbody></table><p>Snapshots con fallo de integridad: {h(report["snapshot_series"]["invalid"])}.</p><h2>06 / Limitaciones metodológicas</h2><p>Los resultados son descriptivos, no inferencias de adopción institucional o mundial. Las lecturas de los almacenes son secuenciales. El informe conserva el estado al generarse y no se actualiza tras nuevas exclusiones. Revisar antes de compartir.</p><ul>')
    parts.extend(f'<li>{h(v)}</li>' for v in report['limitations']);parts.append('</ul><p>JSON: detalle completo y estratos; CSV: indicadores descriptivos por fuente y estrato. Sin conexiones externas ni IA.</p></main></body></html>')
    return ''.join(parts).encode('utf-8')


def export(instance,ident,fmt):
    report,raw=read(instance,ident)
    if fmt=='json':return raw
    if fmt=='csv':return csv_bytes(report)
    if fmt=='html':return html_bytes(report,ident)
    raise ValueError('Formato inválido')


def main():
    p=argparse.ArgumentParser(description=__doc__);sub=p.add_subparsers(dest='cmd',required=True)
    q=sub.add_parser('create');q.add_argument('--csv',default='examples/institutions.csv');q.add_argument('--days',type=int,default=30)
    q=sub.add_parser('export');q.add_argument('id');q.add_argument('--format',choices=('json','csv','html'),required=True)
    q=sub.add_parser('verify');q.add_argument('id');v=p.parse_args()
    try:
        if os.environ.get('QMONITOR_MODE','research')!='research':raise ValueError('Solo research')
        root=Path(os.environ.get('QMONITOR_INSTANCE',Path(__file__).resolve().parents[1]/'instance'))
        if v.cmd=='create':print(create(root,v.csv,v.days))
        elif v.cmd=='verify':read(root,v.id);print('SHA256_VALID (no firma digital)')
        else:
            import sys
            sys.stdout.buffer.write(export(root,v.id,v.format))
    except (ValueError,OSError,KeyError,TypeError,AttributeError,OverflowError,RecursionError,sqlite3.Error) as exc:p.exit(1,f'Operación rechazada: {exc}\n')

if __name__=='__main__':main()
