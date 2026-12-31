"""Static pages of the dashboard with an address of their own: adoption by country and by industry, in three languages.

The dashboard is a single address whose tables are drawn by a script; a search engine can only show it as a whole. These
pages carry the same tables written in the file itself, one address per subject and language. generate.py renders them from
the published aggregates in every edition, so they never hold a figure that the dashboard does not show, and they follow its
rules: basic PQC always in its two parts, the listings led by the part observed on a non-shared address, a withheld segment
as N/A and low coverage flagged. No script runs in them and nothing is loaded from elsewhere.

Names of countries, industries and regions are read from assets/app.js, where the dashboard keeps them.
"""
import datetime, decimal, html, json, re, unicodedata

LANGS=('en','es','pt')
SITE='https://qmonitor.i-314.com/'
SUBJECTS=('country','industry')
def filename(subject,lang): return 'pqc-adoption-by-'+subject+('' if lang=='en' else '-'+lang)+'.html'
PAGES=tuple(filename(s,l) for s in SUBJECTS for l in LANGS)
HOME={'en':'/','es':'/?lang=es','pt':'/?lang=pt'}
OFFER={'en':'https://i-314.com/cryptographic-security-testing.html','es':'https://i-314.com/cryptographic-security-testing-es.html','pt':'https://i-314.com/cryptographic-security-testing-pt.html'}
OG_LOCALE={'en':'en_US','es':'es_AR','pt':'pt_BR'}
def i314_logo(gid):
    """The mark of I-314 as its own site draws it (an open ring with its gradient, and the name), linking there.
    The same markup as in assets/index.html; gid is the id of the gradient, one per copy in a page."""
    return ('<a class="i314" href="https://i-314.com" target="_blank" rel="noopener noreferrer" title="i-314.com">'
            '<svg viewBox="0 0 100 100" aria-hidden="true" focusable="false"><defs><linearGradient id="%s" x1="85%%" y1="15%%" x2="15%%" y2="85%%">'
            '<stop offset="0" stop-color="#c9d6e6"/><stop offset=".4" stop-color="#9fb5d4"/><stop offset=".75" stop-color="#5c8ec9"/><stop offset="1" stop-color="#9fb5d4"/>'
            '</linearGradient></defs><path d="M66 20.5A30 30 0 1 0 77.5 35" fill="none" stroke="url(#%s)" stroke-width="12" stroke-linecap="round"/></svg><b>I-314</b></a>')%(gid,gid)

# Every text, as (English, Spanish, Portuguese). Placeholders are filled with figures already formatted.
TEXT={
 'skip':('Skip to content','Saltar al contenido','Pular para o conteúdo'),
 'sections':('Sections','Secciones','Seções'),
 'independent':('Independent observatory','Observatorio independiente','Observatório independente'),
 'n_home':('Main Panel','Panel principal','Painel principal'),
 'n_country':('Adoption by country','Adopción por país','Adoção por país'),
 'n_industry':('Adoption by industry','Adopción por industria','Adoção por setor'),
 'n_method':('Methodology','Metodología','Metodologia'),
 'n_data':('Open data','Datos abiertos','Dados abertos'),
 'n_research':('Research','Research','Research'),
 'observatory':('GLOBAL POST-QUANTUM CRYPTOGRAPHY OBSERVATORY','OBSERVATORIO GLOBAL DE CRIPTOGRAFÍA POST-CUÁNTICA','OBSERVATÓRIO GLOBAL DE CRIPTOGRAFIA PÓS-QUÂNTICA'),
 'open':('Cryptographic intelligence / Open research','Inteligencia criptográfica / Investigación abierta','Inteligência criptográfica / Pesquisa aberta'),
 'offer':('Explore I-314’s CBOM &amp; Cryptographic Pentesting offering →','Conozca la oferta de I-314 de CBOM y pentesting criptográfico →','Conheça a oferta da I-314 de CBOM e pentesting criptográfico →'),
 'cut':('Cut-off: {date} · Observation window: {days} days · Edition {edition}','Corte: {date} · Ventana de observación: {days} días · Edición {edition}','Corte: {date} · Janela de observação: {days} dias · Edição {edition}'),
 'nd':('N/A','N/D','N/D'),
 # Page by country
 'country_title':('Post-Quantum Adoption by Country: PQC on Public Websites | Q-MONITOR-314','Adopción post-cuántica por país: PQC en sitios web públicos | Q-MONITOR-314','Adoção pós-quântica por país: PQC em sites públicos | Q-MONITOR-314'),
 'country_desc':('PQC adoption tracker by country: share of public websites in {countries} countries that negotiate post-quantum (quantum-safe) cryptography, with coverage and 95% CI.',
                 'Adopción de PQC por país: proporción de sitios web públicos de {countries} países que negocian criptografía post-cuántica (quantum-safe), con cobertura e IC 95%.',
                 'Adoção de PQC por país: que proporção dos sites públicos de {countries} países negocia criptografia pós-quântica (quantum-safe), com cobertura e IC 95%.'),
 'country_small':('PQC ADOPTION TRACKER / BY COUNTRY','MONITOR DE ADOPCIÓN DE PQC / POR PAÍS','MONITOR DE ADOÇÃO DE PQC / POR PAÍS'),
 'country_h1':('Post-quantum adoption <em>by country</em>','Adopción post-cuántica <em>por país</em>','Adoção pós-quântica <em>por país</em>'),
 'country_lead':('How many public websites already negotiate post-quantum (quantum-safe) cryptography in each of the {countries} countries that Q-MONITOR-314 measures. Of {valid} websites with a conclusive measurement, {pqc} ({share}) negotiated a hybrid key exchange with ML-KEM, the algorithm standardized by NIST as FIPS 203.',
                 'Cuántos sitios web públicos negocian ya criptografía post-cuántica (quantum-safe) en cada uno de los {countries} países que mide Q-MONITOR-314. De {valid} sitios con medición concluyente, {pqc} ({share}) negociaron un intercambio de claves híbrido con ML-KEM, el algoritmo estandarizado por el NIST como FIPS 203.',
                 'Quantos sites públicos já negociam criptografia pós-quântica (quantum-safe) em cada um dos {countries} países que o Q-MONITOR-314 mede. De {valid} sites com medição conclusiva, {pqc} ({share}) negociaram uma troca de chaves híbrida com ML-KEM, o algoritmo padronizado pelo NIST como FIPS 203.'),
 'country_h2':('PQC on public websites, country by country','PQC en sitios web públicos, país por país','PQC em sites públicos, país por país'),
 'country_side':('{comparable} of {countries} countries with conclusive coverage of {low} or more','{comparable} de {countries} países con cobertura concluyente de {low} o más','{comparable} de {countries} países com cobertura conclusiva de {low} ou mais'),
 'country_note':('Countries flagged with low coverage (below {low}) are reported but are not comparable with the rest. The country is the one of the institution in the catalog, not the location of the server.',
                 'Los países con la marca de cobertura baja (menos de {low}) se informan, pero no son comparables con el resto. El país es el de la institución en el catálogo, no la ubicación del servidor.',
                 'Os países com a marca de cobertura baixa (menos de {low}) são informados, mas não são comparáveis com os demais. O país é o da instituição no catálogo, não a localização do servidor.'),
 'region_h2':('PQC adoption by region','Adopción de PQC por región','Adoção de PQC por região'),
 # Page by industry
 'industry_title':('Post-Quantum Adoption by Industry: Banking, Healthcare, Government | Q-MONITOR-314','Adopción post-cuántica por industria: banca, salud, gobierno | Q-MONITOR-314','Adoção pós-quântica por setor: bancos, saúde, governo | Q-MONITOR-314'),
 'industry_desc':('PQC adoption tracker by industry: share of public websites that negotiate post-quantum (quantum-safe) cryptography in {sectors} industries, also by country.',
                  'Adopción de PQC por industria: proporción de sitios web públicos que negocian criptografía post-cuántica (quantum-safe) en {sectors} industrias y por país.',
                  'Adoção de PQC por setor: que proporção dos sites públicos negocia criptografia pós-quântica (quantum-safe) em {sectors} setores, também por país.'),
 'industry_small':('PQC ADOPTION TRACKER / BY INDUSTRY','MONITOR DE ADOPCIÓN DE PQC / POR INDUSTRIA','MONITOR DE ADOÇÃO DE PQC / POR SETOR'),
 'industry_h1':('Post-quantum adoption <em>by industry</em>','Adopción post-cuántica <em>por industria</em>','Adoção pós-quântica <em>por setor</em>'),
 'industry_lead':('How many public websites already negotiate post-quantum (quantum-safe) cryptography in each of the {sectors} industries that Q-MONITOR-314 measures, in {countries} countries. Of {valid} websites with a conclusive measurement, {pqc} ({share}) negotiated a hybrid key exchange with ML-KEM, the algorithm standardized by NIST as FIPS 203.',
                  'Cuántos sitios web públicos negocian ya criptografía post-cuántica (quantum-safe) en cada una de las {sectors} industrias que mide Q-MONITOR-314, en {countries} países. De {valid} sitios con medición concluyente, {pqc} ({share}) negociaron un intercambio de claves híbrido con ML-KEM, el algoritmo estandarizado por el NIST como FIPS 203.',
                  'Quantos sites públicos já negociam criptografia pós-quântica (quantum-safe) em cada um dos {sectors} setores que o Q-MONITOR-314 mede, em {countries} países. De {valid} sites com medição conclusiva, {pqc} ({share}) negociaram uma troca de chaves híbrida com ML-KEM, o algoritmo padronizado pelo NIST como FIPS 203.'),
 'industry_h2':('PQC on public websites, industry by industry','PQC en sitios web públicos, industria por industria','PQC em sites públicos, setor por setor'),
 'industry_note':('Industries flagged with low coverage (below {low}) are reported but are not comparable with the rest.',
                  'Las industrias con la marca de cobertura baja (menos de {low}) se informan, pero no son comparables con el resto.',
                  'Os setores com a marca de cobertura baixa (menos de {low}) são informados, mas não são comparáveis com os demais.'),
 'matrix_h2':('PQC adoption by country and industry','Adopción de PQC por país e industria','Adoção de PQC por país e setor'),
 'matrix_note':('Countries in alphabetical order. {cell} An asterisk marks few cases (fewer than {min} websites with PQC) or coverage below {low}: read it with caution. N/A means fewer than {min} measured websites, or a figure withheld so that another one cannot be worked out by difference; it never means 0%.',
                'Países en orden alfabético. {cell} Un asterisco marca pocos casos (menos de {min} sitios con PQC) o cobertura menor a {low}: conviene leerla con cautela. N/D significa menos de {min} sitios medidos, o una cifra retenida para que no pueda deducirse otra por diferencia; nunca significa 0%.',
                'Países em ordem alfabética. {cell} Um asterisco marca poucos casos (menos de {min} sites com PQC) ou cobertura inferior a {low}: convém ler com cautela. N/D significa menos de {min} sites medidos, ou um número retido para que outro não possa ser deduzido por diferença; nunca significa 0%.'),
 'cell_two':('Each cell gives the two parts of basic PQC as a share of the measured websites, possibly in-house + third-party, and below them how many websites were measured.',
             'Cada celda da las dos partes del PQC básico como proporción de los sitios medidos, posiblemente propio + de terceros, y debajo cuántos sitios se midieron.',
             'Cada célula apresenta as duas partes da PQC básica como proporção dos sites medidos, possivelmente própria + de terceiros, e abaixo quantos sites foram medidos.'),
 'cell_one':('Each cell gives the share of the measured websites with basic PQC or higher, and below it how many websites were measured.',
             'Cada celda da la proporción de los sitios medidos con PQC básico o superior, y debajo cuántos sitios se midieron.',
             'Cada célula apresenta a proporção dos sites medidos com PQC básica ou superior, e abaixo quantos sites foram medidos.'),
 'sorted':('Sorted by the part marked in green, the highest first.','Ordenado por la parte marcada en verde, de mayor a menor.','Ordenado pela parte marcada em verde, da maior para a menor.'),
 # Shared by both
 'caution':('The figures describe websites, not organizations: on shared infrastructure the provider usually enables PQC for all its customers at once. No result is published for any individual institution, unless whoever controls its site asks for a badge.',
            'Las cifras describen sitios web, no organizaciones: en infraestructura compartida el proveedor suele activar PQC para todos sus clientes a la vez. No se publica el resultado de ninguna institución, salvo que quien controla su sitio pida una insignia.',
            'Os números descrevem sites, não organizações: em infraestrutura compartilhada, o provedor costuma ativar PQC para todos os seus clientes de uma vez. O resultado de nenhuma instituição é publicado, a não ser que quem controla o seu site peça um selo.'),
 'key':('How to read basic PQC: two colours, two different things','Cómo leer el PQC básico: dos colores, dos cosas distintas','Como ler a PQC básica: duas cores, duas coisas diferentes'),
 'key_own':('<b>Green · possibly in-house.</b> Observed on an address that the site does not share with other catalog domains. It may be the institution’s own decision, or a provider that the catalog cannot reveal.',
            '<b>Verde · posiblemente propio.</b> Observado en una dirección que el sitio no comparte con otros dominios del catálogo. Puede ser una decisión de la institución, o un proveedor que el catálogo no detecta.',
            '<b>Verde · possivelmente própria.</b> Observada em um endereço que o site não compartilha com outros domínios do catálogo. Pode ser uma decisão da instituição, ou um provedor que o catálogo não detecta.'),
 'key_third':('<b>Blue · third-party.</b> Observed on shared infrastructure, where the operator usually enables it for all its customers at once.',
              '<b>Azul · de terceros.</b> Observado en infraestructura compartida, donde el operador suele activarlo para todos sus clientes a la vez.',
              '<b>Azul · de terceiros.</b> Observada em infraestrutura compartilhada, onde o operador costuma ativá-la para todos os seus clientes de uma vez.'),
 'h_country':('Country','País','País'),'h_region':('Region','Región','Região'),'h_industry':('Industry','Industria','Setor'),
 'h_measured':('Measured websites','Sitios medidos','Sites medidos'),'h_coverage':('Coverage','Cobertura','Cobertura'),
 'h_bar':('Basic PQC, in its two parts','PQC básico, en sus dos partes','PQC básica, em suas duas partes'),
 'h_own':('Possibly in-house','Posiblemente propio','Possivelmente própria'),'h_third':('Third-party','De terceros','De terceiros'),
 'h_sum':('Sum · basic or higher','Suma · básico o superior','Soma · básica ou superior'),'h_ci':('95% CI','IC 95%','IC 95%'),
 'of':('{a} of {b}','{a} de {b}','{a} de {b}'),
 'low':('low coverage','cobertura baja','cobertura baixa'),
 'narrow':('Summary view: wider screens also show the region, the counts and the intervals.','Vista resumida: en pantallas más anchas se muestran también la región, los recuentos y los intervalos.','Visualização resumida: em telas mais largas também aparecem a região, as contagens e os intervalos.'),
 'faq_h2':('Reading these figures','Cómo leer estas cifras','Como ler estes números'),
 'q1':('Does a website with PQC mean that the organization has migrated?','¿Un sitio web con PQC significa que la organización migró?','Um site com PQC significa que a organização migrou?'),
 'a1':('No. One TLS 1.3 connection to the public website is measured, not internal systems, APIs, email or stored data. A website without PQC is not insecure for that reason either.',
       'No. Se mide una conexión TLS 1.3 al sitio web público, no los sistemas internos, las APIs, el correo ni los datos almacenados. Un sitio sin PQC tampoco es inseguro por eso.',
       'Não. Mede-se uma conexão TLS 1.3 ao site público, não os sistemas internos, as APIs, o e-mail nem os dados armazenados. Um site sem PQC também não é inseguro por isso.'),
 'q2':('Is this a ranking?','¿Es un ranking?','É um ranking?'),
 'a2':('No. The catalog is not a probability sample, coverage differs between segments and there is a single measurement point. Read each share together with its coverage and its interval.',
       'No. El catálogo no es una muestra probabilística, la cobertura cambia entre segmentos y hay un solo punto de medición. Cada proporción se lee junto con su cobertura y su intervalo.',
       'Não. O catálogo não é uma amostra probabilística, a cobertura varia entre segmentos e há um único ponto de medição. Cada proporção deve ser lida junto com sua cobertura e seu intervalo.'),
 'q3':('What counts as post-quantum here?','¿Qué cuenta como post-cuántico?','O que conta como pós-quântico?'),
 'a3':('Only an algorithm standardized by NIST that was actually negotiated: ML-KEM (FIPS 203) in the key exchange or ML-DSA (FIPS 204) in the authentication. TLS 1.3 with classical algorithms only is never counted as PQC.',
       'Solo un algoritmo estandarizado por el NIST que efectivamente se negoció: ML-KEM (FIPS 203) en el intercambio de claves o ML-DSA (FIPS 204) en la autenticación. TLS 1.3 solo con algoritmos clásicos nunca se cuenta como PQC.',
       'Apenas um algoritmo padronizado pelo NIST que foi efetivamente negociado: ML-KEM (FIPS 203) na troca de chaves ou ML-DSA (FIPS 204) na autenticação. TLS 1.3 apenas com algoritmos clássicos nunca é contado como PQC.'),
 'q4':('How current are the figures?','¿Qué tan actuales son las cifras?','Quão atuais são os números?'),
 'a4':('This page is rebuilt with every edition of the observatory, whose cut-off date is above. Each site is measured again normally within three weeks.',
       'Esta página se rehace con cada edición del observatorio, cuya fecha de corte figura arriba. Cada sitio se vuelve a medir normalmente dentro de las tres semanas.',
       'Esta página é refeita a cada edição do observatório, cuja data de corte consta acima. Cada site é medido novamente, em geral, dentro de três semanas.'),
 'more':('Continue in the observatory: <a href="{home}">interactive panel with map and filters</a> · <a href="{other}">{othername}</a> · <a href="{home}#metodologia">methodology and limitations</a> · <a href="{home}#datos">open data (CSV, JSON)</a>',
         'Seguir en el observatorio: <a href="{home}">panel interactivo con mapa y filtros</a> · <a href="{other}">{othername}</a> · <a href="{home}#metodologia">metodología y limitaciones</a> · <a href="{home}#datos">datos abiertos (CSV, JSON)</a>',
         'Continuar no observatório: <a href="{home}">painel interativo com mapa e filtros</a> · <a href="{other}">{othername}</a> · <a href="{home}#metodologia">metodologia e limitações</a> · <a href="{home}#datos">dados abertos (CSV, JSON)</a>'),
 'bottom':('Scientific transparency','Transparencia científica','Transparência científica'),
}

def names(js):
    """Country, industry and region names in the three languages, from the dashboard's own tables."""
    def table(name):
        block=js[js.index('const '+name+' = {'):]; return dict(re.findall(r"\b([A-Z]{2}): '([^']+)'",block[:block.index('};')]))
    def group(name):
        block=js[js.index('  '+name+': {'):]; block=block[:block.index('\n  }')]
        return {k:v for k,*v in re.findall(r"\b([A-Z_]+): \['([^']+)', '([^']+)', '([^']+)'\]",block)}
    return {'en':table('COUNTRY_EN'),'pt':table('COUNTRY_PT')},group('sector'),group('region')

def number(n,lang): return format(n,',d').replace(',',',' if lang=='en' else '.')
def percent(k,n,lang,places=1):
    """As the dashboard prints it: rounded half up on the value the browser computes."""
    if not n: return None
    x=decimal.Decimal(100*k/n).quantize(decimal.Decimal(1).scaleb(-places),decimal.ROUND_HALF_UP)
    return str(x).replace('.','.' if lang=='en' else ',')+'%'
def wilson(k,n):
    z=1.959964;p=k/n;a=z*z/n;centre=p+a/2;half=z*(p*(1-p)/n+a/(4*n))**.5
    return max(0,(centre-half)/(1+a)),min(1,(centre+half)/(1+a))
def interval(k,n,lang):
    lo,hi=wilson(k,n);return percent(lo,1,lang)[:-1]+'–'+percent(hi,1,lang)
def own(v): return v['hybrid']-v['both']-v['hybrid_shared']
def lead(v,known): return (own(v) if known else v['pqc'])/v['valid']
def order(items,name,known):
    """The order of every listing of the dashboard: the part on a non-shared address first, then the name; withheld last."""
    return sorted(items,key=lambda k:(items[k] is None,-lead(items[k],known) if items[k] else 0,_plain(name(k))))

def bar(v,known):
    """The two parts on a 0-100 scale. Drawn with SVG attributes: the site's policy allows no style in the markup."""
    a=100*lead(v,known);b=100*v['hybrid_shared']/v['valid'] if known else 0
    return f'<svg class="parts" viewBox="0 0 100 10" preserveAspectRatio="none" aria-hidden="true" focusable="false"><rect class="p-own" width="{a:.1f}" height="10"/><rect class="p-third" x="{a:.1f}" width="{b:.1f}" height="10"/></svg>'

def render(data,js,icon,style='style.css'):
    """The pages of an edition, as {file name: text}. `js` is the dashboard's script and `icon` its icon."""
    known=data['overall']['hybrid_shared'] is not None   # without the split by infrastructure the pages give the sum only, as the dashboard does
    foreign,sectors,regions=names(js)
    missing=sorted(set(data['countries'])-set(foreign['en']) | set(data['countries'])-set(foreign['pt']) | set(data['sector'])-set(sectors) | set(data['region'])-set(regions))
    if missing: raise ValueError('Faltan nombres en app.js para '+', '.join(missing))
    out={}
    for i,lang in enumerate(LANGS):
        t=lambda k,**kw:TEXT[k][i].format(**kw) if kw else TEXT[k][i]
        country=lambda c:data['countries'][c] if lang=='es' else foreign[lang][c]
        sector=lambda s:sectors[s][i]; region=lambda r:regions[r][i]
        esc=lambda s:html.escape(s,quote=False)
        n=lambda x:number(x,lang)
        low=f"{data['low_coverage_pct']}%"; weak=lambda v:100*v['valid']/v['scope']<data['low_coverage_pct']
        # The date is numeric on purpose: names of months are common words, and one of them is the name of a cataloged institution.
        day=f"{datetime.datetime.fromisoformat(data['cut_utc']):%Y-%m-%d, %H:%M} UTC"
        total=data['overall']
        facts=dict(countries=data['scope']['countries'],sectors=data['scope']['sectors'],valid=n(total['valid']),pqc=n(total['hybrid']),share=percent(total['hybrid'],total['valid'],lang))
        ast=lambda kind:f'<span class="ast {kind}" aria-hidden="true">*</span>'
        def listing(items,name,first,extra=None):
            heads=[esc(t(first)),*([esc(t('h_region'))] if extra else []),esc(t('h_measured')),esc(t('h_coverage')),*([esc(t('h_bar')),ast('own')+esc(t('h_own')),ast('third')+esc(t('h_third'))] if known else []),esc(t('h_sum')),esc(t('h_ci'))]
            rows=[]
            for k in order(items,name,known):
                v=items[k];first_cells=[esc(extra(k))] if extra else []
                if v is None:
                    rows.append('<tr class="nd"><th scope="row">'+esc(name(k))+'</th>'+''.join(f'<td>{c}</td>' for c in first_cells+[t('nd')]*(7 if known else 4))+'</tr>');continue
                flag=f'<span class="flag">{esc(t("low"))}</span>' if weak(v) else ''
                parts=[bar(v,known),'<b>'+percent(own(v),v['valid'],lang)+'</b>',percent(v['hybrid_shared'],v['valid'],lang)] if known else []
                cells=first_cells+[t('of',a=n(v['valid']),b=n(v['scope'])),percent(v['valid'],v['scope'],lang),*parts,'<span class="total">'+percent(v['pqc'],v['valid'],lang)+'</span>',interval(v['pqc'],v['valid'],lang)]
                rows.append(f'<tr{" class=%slow%s"%(chr(34),chr(34)) if weak(v) else ""}><th scope="row">{esc(name(k))}{flag}</th>'+''.join(f'<td>{c}</td>' for c in cells)+'</tr>')
            return f'<div class="tablewrap"><table class="flat{" with-region" if extra else ""}{"" if known else " plain"}"><thead><tr>'+''.join(f'<th scope="col">{h}</th>' for h in heads)+'</tr></thead><tbody>\n'+'\n'.join(rows)+'\n</tbody></table></div>'+f'<p class="note narrow">{esc(t("narrow"))}</p>'
        def matrix():
            cols=order(data['sector'],sector,known);rows=[]
            for c in sorted(data['matrix'],key=lambda c:_plain(country(c))):
                cells=[]
                for s in cols:
                    v=data['matrix'][c].get(s)
                    if v is None: cells.append(f'<td class="nd">{t("nd")}</td>');continue
                    mark='<span class="star">*</span>' if v['pqc']<data['minimum'] or weak(v) else ''
                    parts=f'<b>{percent(own(v),v["valid"],lang,0)}</b> + {percent(v["hybrid_shared"],v["valid"],lang,0)}' if known else f'<b>{percent(v["pqc"],v["valid"],lang,0)}</b>'
                    cells.append(f'<td>{parts}{mark}<small>{n(v["valid"])}</small></td>')
                rows.append(f'<tr><th scope="row">{esc(country(c))}</th>'+''.join(cells)+'</tr>')
            return '<div class="tablewrap"><table class="flat-matrix"><thead><tr>'+''.join(f'<th scope="col">{esc(h)}</th>' for h in [t('h_country'),*map(sector,cols)])+'</tr></thead><tbody>\n'+'\n'.join(rows)+'\n</tbody></table></div>'
        key=f'<div class="key"><p>{esc(t("key"))}</p><p>{ast("own")}{t("key_own")}</p><p>{ast("third")}{t("key_third")}</p></div>\n' if known else ''
        sort=t('sorted')+' ' if known else ''
        for subject in SUBJECTS:
            title,desc=t(subject+'_title'),t(subject+'_desc',**facts);name=filename(subject,lang);url=SITE+name;other=SUBJECTS[1-SUBJECTS.index(subject)]
            links=''.join(f'<link rel="alternate" hreflang="{l}" href="{SITE}{filename(subject,l)}">' for l in LANGS)+f'<link rel="alternate" hreflang="x-default" href="{SITE}{filename(subject,"en")}">'
            ld={'@context':'https://schema.org','@graph':[
                {'@type':'WebPage','@id':url,'url':url,'name':title.split(' | ')[0],'description':desc,'inLanguage':lang,'dateModified':data['cut_utc'][:10],'isPartOf':{'@id':SITE+'#website'},'about':{'@id':SITE+'#dataset'},'publisher':{'@type':'Organization','@id':'https://i-314.com/#organization','name':'I-314','url':'https://i-314.com'}},
                {'@type':'BreadcrumbList','itemListElement':[{'@type':'ListItem','position':1,'name':'Q-MONITOR-314','item':SITE+HOME[lang][1:]},{'@type':'ListItem','position':2,'name':t('n_'+subject),'item':url}]}]}
            nav=[(HOME[lang],t('n_home'),False),(filename('country',lang),t('n_country'),subject=='country'),(filename('industry',lang),t('n_industry'),subject=='industry'),(HOME[lang]+'#metodologia',t('n_method'),False),(HOME[lang]+'#datos',t('n_data'),False),(HOME[lang]+'#research',t('n_research'),False)]
            if subject=='country':
                comparable=sum(v is not None and not weak(v) for v in data['country'].values())
                body=f'''<section class="panel"><div class="heading"><h2>{esc(t('country_h2'))}</h2><span class="muted">{esc(t('country_side',comparable=comparable,countries=facts['countries'],low=low))}</span></div>
{key}<p class="note">{esc(sort+t('country_note',low=low))}</p>
{listing(data['country'],country,'h_country',lambda c:region(data['country_regions'][c]))}
</section>

<section class="panel"><h2>{esc(t('region_h2'))}</h2>
{listing(data['region'],region,'h_region')}
</section>'''
            else:
                body=f'''<section class="panel"><h2>{esc(t('industry_h2'))}</h2>
{key}<p class="note">{esc(sort+t('industry_note',low=low))}</p>
{listing(data['sector'],sector,'h_industry')}
</section>

<section class="panel"><h2>{esc(t('matrix_h2'))}</h2>
<p class="note">{esc(t('matrix_note',low=low,min=data['minimum'],cell=t('cell_two' if known else 'cell_one')))}</p>
{matrix()}
</section>'''
            faq=''.join(f'<article><h3>{esc(t("q"+q))}</h3><p>{esc(t("a"+q))}</p></article>' for q in '1234')
            out[name]=f'''<!doctype html>
<html lang="{lang}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>{esc(title)}</title><meta name="description" content="{html.escape(desc)}"><link rel="canonical" href="{url}">{links}<meta property="og:type" content="website"><meta property="og:site_name" content="Q-MONITOR-314"><meta property="og:title" content="{html.escape(title)}"><meta property="og:description" content="{html.escape(desc)}"><meta property="og:url" content="{url}"><meta property="og:locale" content="{OG_LOCALE[lang]}"><meta property="og:image" content="https://i-314.com/og-i314.png"><meta property="og:image:width" content="1200"><meta property="og:image:height" content="630"><meta property="og:image:alt" content="I-314"><meta name="twitter:card" content="summary_large_image"><meta name="theme-color" content="#202124">{icon}<script type="application/ld+json">{json.dumps(ld,ensure_ascii=False,separators=(',',':'))}</script><link rel="stylesheet" href="{style}"></head><body>
<a class="skip" href="#top">{esc(t('skip'))}</a>
<aside><div class="brand"><span class="orb"></span><div>Q-MONITOR-<b>314</b><small>I-314 RESEARCH DIVISION</small></div></div>
<nav aria-label="{esc(t('sections'))}">{''.join(f'<a href="{h}"'+(' class="on" aria-current="page"' if on else '')+f'>{esc(x)}</a>' for h,x,on in nav)}</nav>
<footer>{i314_logo('i314-side')}{esc(t('independent'))}<br>© I-314 S.A.</footer></aside>
<main>
<header>
<div><small>{esc(t('observatory'))}</small><div class="muted">{esc(t('open'))}</div></div>
<div class="top"><div class="langs">{''.join(f'<a href="{filename(subject,l)}" hreflang="{l}" title="{x}"'+(' aria-current="true"' if l==lang else '')+f'>{l.upper()}</a>' for l,x in zip(LANGS,('English','Español','Português')))}</div><a class="tag" href="{OFFER[lang]}" target="_blank" rel="noopener noreferrer">{t('offer')}</a></div>
</header>

<section id="top" class="hero">
<small>{esc(t(subject+'_small'))}</small>
<h1>{t(subject+'_h1')}</h1>
<p>{esc(t(subject+'_lead',**facts))}</p>
<p>{esc(t('caution'))}</p>
<p class="muted">{esc(t('cut',date=day,days=data['window_days'],edition=data['edition']))}</p>
</section>

{body}

<section class="panel"><h2>{esc(t('faq_h2'))}</h2>
<div class="method-grid terms">{faq}</div>
<p class="note">{t('more',home=HOME[lang],other=filename(other,lang),othername=esc(t('n_'+other)).lower())}</p>
</section>
<div class="bottom">{i314_logo('i314-foot')}Q-MONITOR-314 · I-314 S.A. · {esc(t('bottom'))}</div>
</main>
</body></html>
'''
    if tuple(out)!=tuple(filename(s,l) for l in LANGS for s in SUBJECTS): raise ValueError('Páginas inesperadas')
    return {f:out[f] for f in PAGES}

def _plain(text):
    return ''.join(c for c in unicodedata.normalize('NFKD',text.casefold()) if not unicodedata.combining(c))
