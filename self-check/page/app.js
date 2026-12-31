// Q-MONITOR-314 · self-check page. No library, no storage: the host and the key of a check live in the address of
// the page, after the #, which a browser never sends to a server. The only request with data is the POST of run().
'use strict';
const LANGS = ['en', 'es', 'pt'], LOCALES = ['en-US', 'es-AR', 'pt-BR'];
const asked = new URLSearchParams(location.search).get('lang');
let lang = LANGS.includes(asked) ? asked : 'en';
const at = () => LANGS.indexOf(lang);

const T = {
  docTitle: ['Check your own site · Q-MONITOR-314', 'Chequee su propio sitio · Q-MONITOR-314', 'Verifique o seu próprio site · Q-MONITOR-314'],
  back: ['← Dashboard', '← Tablero', '← Painel'],
  proto: ['Prototype: it runs on this computer only and is not published.', 'Prototipo: corre solo en esta computadora y no está publicado.', 'Protótipo: roda apenas no computador local e não está publicado.'],
  kicker: ['SELF-CHECK', 'CHEQUEO DEL SITIO PROPIO', 'VERIFICAÇÃO DO PRÓPRIO SITE'],
  title: ['Check your own site', 'Chequee su propio sitio', 'Verifique o seu próprio site'],
  lead: ['See what your website negotiates today: whether its key exchange is post-quantum and which key proves its identity. Only for sites whose DNS you control: you show it with a TXT record.',
    'Vea qué negocia hoy su sitio web: si el intercambio de claves es post-cuántico y con qué clave prueba su identidad. Solo para sitios cuyo DNS usted controla: lo demuestra con un registro TXT.',
    'Veja o que o seu site negocia hoje: se a troca de chaves é pós-quântica e com que chave ele prova sua identidade. Apenas para sites cujo DNS você controla: você demonstra isso com um registro TXT.'],
  s1Title: ['1 · Your site', '1 · Su sitio', '1 · O seu site'],
  s1Label: ['Name of the site, as people visit it', 'Nombre del sitio, tal como se lo visita', 'Nome do site, tal como é visitado'],
  s1Button: ['Continue', 'Continuar', 'Continuar'],
  s1Hint: ['Only the name, such as www.example.org. The check is made for exactly that name.', 'Solo el nombre, como www.example.org. El chequeo se hace exactamente para ese nombre.', 'Apenas o nome, como www.example.org. A verificação é feita exatamente para esse nome.'],
  errDomain: ['That does not look like the name of a site. Write it like www.example.org.', 'Eso no parece el nombre de un sitio. Escríbalo como www.example.org.', 'Isso não parece o nome de um site. Escreva como www.example.org.'],
  s2Title: ['2 · Show that it is yours', '2 · Demuestre que es suyo', '2 · Mostre que é seu'],
  s2Text: ['Add this record to the DNS of your domain. Whoever can do that controls the name of the site, and that is all we ask for.',
    'Agregue este registro en el DNS de su dominio. Quien puede hacerlo controla el nombre del sitio, y es lo único que pedimos.',
    'Adicione este registro ao DNS do seu domínio. Quem pode fazer isso controla o nome do site, e é só o que pedimos.'],
  recType: ['Type', 'Tipo', 'Tipo'], recName: ['Name', 'Nombre', 'Nome'], recValue: ['Value', 'Valor', 'Valor'],
  copy: ['Copy', 'Copiar', 'Copiar'], copied: ['Copied', 'Copiado', 'Copiado'],
  s2Panel: ['If your DNS panel adds the domain by itself, write only the part of the name that comes before it.',
    'Si su panel de DNS agrega el dominio por su cuenta, escriba solo la parte del nombre que va antes.',
    'Se o seu painel de DNS acrescenta o domínio sozinho, escreva apenas a parte do nome que vem antes.'],
  s2Keep: ['Keep the address of this page: it carries the key of this check, and whoever has it can run the check and see the result. The key is stored nowhere else: not on your device, not on our server.',
    'Guarde la dirección de esta página: lleva la clave de este chequeo, y quien la tenga puede hacerlo y ver el resultado. La clave no se guarda en ningún otro lado: ni en su dispositivo ni en nuestro servidor.',
    'Guarde o endereço desta página: ele leva a chave desta verificação, e quem o tiver pode fazê-la e ver o resultado. A chave não é guardada em nenhum outro lugar: nem no seu dispositivo nem no nosso servidor.'],
  runButton: ['Check now', 'Chequear ahora', 'Verificar agora'], resetButton: ['Use another site', 'Usar otro sitio', 'Usar outro site'],
  working: ['Looking for the record and measuring… it can take up to half a minute.', 'Buscando el registro y midiendo… puede llevar hasta medio minuto.', 'Procurando o registro e medindo… pode levar até meio minuto.'],
  notYetZone: ['We do not see the record yet; we asked the name servers of your domain. A new record can take a few minutes to appear. Check that name and value are exactly the ones above.',
    'Todavía no vemos el registro; lo consultamos en los servidores de nombres de su dominio. Un registro nuevo puede tardar unos minutos en aparecer. Revise que nombre y valor sean exactamente los de arriba.',
    'Ainda não vemos o registro; consultamos os servidores de nomes do seu domínio. Um registro novo pode levar alguns minutos para aparecer. Confira se nome e valor são exatamente os de cima.'],
  notYetResolver: ['We do not see the record yet; the name servers of your domain could not be asked, so a public resolver was. A new record can take longer to appear there. Check that name and value are exactly the ones above.',
    'Todavía no vemos el registro; no se pudo consultar a los servidores de nombres de su dominio, así que se consultó a un resolvedor público. Un registro nuevo puede tardar más en aparecer ahí. Revise que nombre y valor sean exactamente los de arriba.',
    'Ainda não vemos o registro; não foi possível consultar os servidores de nomes do seu domínio, então consultou-se um resolvedor público. Um registro novo pode demorar mais para aparecer ali. Confira se nome e valor são exatamente os de cima.'],
  rate_limited: ['Too many checks for now. Try again in an hour.', 'Demasiados chequeos por ahora. Pruebe de nuevo en una hora.', 'Verificações demais por agora. Tente de novo em uma hora.'],
  busy: ['The service is busy. Try again in a minute.', 'El servicio está ocupado. Pruebe de nuevo en un minuto.', 'O serviço está ocupado. Tente de novo em um minuto.'],
  no_address: ['The record is there, but that name has no address in DNS.', 'El registro está, pero ese nombre no tiene dirección en DNS.', 'O registro está lá, mas esse nome não tem endereço no DNS.'],
  no_public_address: ['The record is there, but that name does not lead to a public address.', 'El registro está, pero ese nombre no lleva a una dirección pública.', 'O registro está lá, mas esse nome não leva a um endereço público.'],
  unreachable: ['The record is there, but the site did not answer on port 443.', 'El registro está, pero el sitio no respondió en el puerto 443.', 'O registro está lá, mas o site não respondeu na porta 443.'],
  dns_unavailable: ['The DNS could not be asked right now. Try again in a few minutes.', 'No se pudo consultar el DNS en este momento. Pruebe de nuevo en unos minutos.', 'Não foi possível consultar o DNS agora. Tente de novo em alguns minutos.'],
  invalid_domain: ['The service does not accept that name. Write it like www.example.org.', 'El servicio no acepta ese nombre. Escríbalo como www.example.org.', 'O serviço não aceita esse nome. Escreva como www.example.org.'],
  failed: ['The check could not be made. Try again later.', 'No se pudo hacer el chequeo. Pruebe de nuevo más tarde.', 'Não foi possível fazer a verificação. Tente de novo mais tarde.'],
  s3Title: ['3 · What your site negotiates', '3 · Qué negocia su sitio', '3 · O que o seu site negocia'],
  measured: ['{0} · address {1} · {2} UTC', '{0} · dirección {1} · {2} UTC', '{0} · endereço {1} · {2} UTC'],
  kex: ['Key exchange', 'Intercambio de claves', 'Troca de chaves'],
  kexHybrid: ['Post-quantum', 'Post-cuántico', 'Pós-quântica'],
  kexHybridText: ['Offered {0}, your site took it: the keys of the session are agreed with ML-KEM-768 combined with X25519. NIST: its ML-KEM part is acceptable, with no end date.',
    'Se le ofreció {0} y su sitio lo aceptó: las claves de la sesión se acuerdan con ML-KEM-768 combinado con X25519. NIST: su parte ML-KEM está admitida, sin fecha de fin.',
    'Foi oferecido {0} e o seu site aceitou: as chaves da sessão são acordadas com ML-KEM-768 combinado com X25519. NIST: sua parte ML-KEM é admitida, sem data de término.'],
  kexOther: ['Post-quantum, another group', 'Post-cuántico, otro grupo', 'Pós-quântica, outro grupo'],
  kexOtherText: ['Offered X25519MLKEM768, your site asked for {0} instead: a group with ML-KEM, but not the one the observatory offers.',
    'Se le ofreció X25519MLKEM768 y su sitio pidió {0}: un grupo con ML-KEM, pero no el que ofrece el observatorio.',
    'Foi oferecido X25519MLKEM768 e o seu site pediu {0}: um grupo com ML-KEM, mas não o que o observatório oferece.'],
  kexClassic: ['Classical', 'Clásico', 'Clássica'],
  kexClassicText: ['Offered a post-quantum exchange, your site chose {0}. That exchange is not post-quantum: traffic recorded today stays exposed to a future quantum computer able to break it.',
    'Se le ofreció un intercambio post-cuántico y su sitio eligió {0}. Ese intercambio no es post-cuántico: el tráfico que se grabe hoy queda expuesto a una futura computadora cuántica capaz de romperlo.',
    'Foi oferecida uma troca pós-quântica e o seu site escolheu {0}. Esta troca não é pós-quântica: o tráfego gravado hoje fica exposto a um futuro computador quântico capaz de quebrá-la.'],
  kexOld: ['No TLS 1.3', 'Sin TLS 1.3', 'Sem TLS 1.3'],
  kexOldText: ['Your site did not negotiate TLS 1.3, and the post-quantum exchange exists only there.', 'Su sitio no negoció TLS 1.3, y el intercambio post-cuántico existe solo ahí.', 'O seu site não negociou TLS 1.3, e a troca pós-quântica só existe ali.'],
  kexNone: ['No result', 'Sin resultado', 'Sem resultado'],
  kexNoneText: ['Your site gave no readable answer to the post-quantum offer.', 'Su sitio no dio una respuesta legible a la oferta post-cuántica.', 'O seu site não deu uma resposta legível à oferta pós-quântica.'],
  sig: ['Identity (key of the certificate)', 'Identidad (clave del certificado)', 'Identidade (chave do certificado)'],
  sigPqc: ['Post-quantum', 'Post-cuántica', 'Pós-quântica'], sigSmall: ['Classical · 2027 deadline', 'Clásica · plazo 2027', 'Clássica · prazo 2027'],
  sigLarge: ['Classical · 2032 horizon', 'Clásica · horizonte 2032', 'Clássica · horizonte 2032'], sigWeak: ['Below the minimum', 'Por debajo del mínimo', 'Abaixo do mínimo'],
  sigUnlisted: ['Not itemized', 'Sin detallar', 'Sem detalhar'], sigNone: ['Not read', 'No se leyó', 'Não lida'],
  sigPqcText: ['NIST: acceptable, with no end date.', 'NIST: admitida, sin fecha de fin.', 'NIST: admitida, sem data de término.'],
  sigSmallText: ['NIST: deprecated now, disallowed after 31 December 2027.', 'NIST: desaconsejada ahora, no admitida después del 31 de diciembre de 2027.', 'NIST: desaconselhada agora, não admitida depois de 31 de dezembro de 2027.'],
  sigLargeText: ['NIST: acceptable through 2028, deprecated from 2029, planned to be disallowed after 2032.', 'NIST: admitida hasta 2028, desaconsejada desde 2029, retiro previsto después de 2032.', 'NIST: admitida até 2028, desaconselhada a partir de 2029, retirada prevista depois de 2032.'],
  sigWeakText: ['Shorter than the 2048 bits NIST asks of an RSA key.', 'Más corta que los 2048 bits que NIST pide a una clave RSA.', 'Mais curta que os 2048 bits que o NIST pede a uma chave RSA.'],
  sigUnlistedText: ['Not in the NIST table this page follows.', 'No figura en la tabla de NIST que sigue esta página.', 'Não consta na tabela do NIST que esta página segue.'],
  sigNoneText: ['The certificate could not be read.', 'No se pudo leer el certificado.', 'Não foi possível ler o certificado.'],
  sigAll: ['Post-quantum signatures among the measured websites: {0} of {1}.', 'Firmas post-cuánticas entre los sitios web medidos: {0} de {1}.', 'Assinaturas pós-quânticas entre os sites medidos: {0} de {1}.'],
  tls: ['Protocol and certificate', 'Protocolo y certificado', 'Protocolo e certificado'],
  tlsValid: ['Valid', 'Válido', 'Válido'], tlsInvalid: ['Not valid', 'No válido', 'Não válido'],
  tlsValidText: ['{0}. The certificate is valid for this name and expires on {1}.', '{0}. El certificado es válido para este nombre y vence el {1}.', '{0}. O certificado é válido para este nome e vence em {1}.'],
  tlsInvalidText: ['{0}. The certificate did not validate: {1}.', '{0}. El certificado no validó: {1}.', '{0}. O certificado não validou: {1}.'],
  expired: ['it has expired', 'está vencido', 'está vencido'], not_yet_valid: ['it is not valid yet', 'todavía no rige', 'ainda não vigora'],
  self_signed: ['it is self-signed', 'es autofirmado', 'é autoassinado'], unknown_issuer: ['its issuer is not recognized', 'no se reconoce a su emisor', 'seu emissor não é reconhecido'],
  name_mismatch: ['it is for another name', 'es para otro nombre', 'é para outro nome'], not_valid: ['the validation failed', 'la validación falló', 'a validação falhou'],
  obs: ['In the observatory', 'En el observatorio', 'No observatório'],
  obsPqc: ['With PQC', 'Con PQC', 'Com PQC'], obsNo: ['Without PQC', 'Sin PQC', 'Sem PQC'], obsMaybe: ['Uncertain', 'Incierto', 'Incerto'], obsNone: ['Not conclusive', 'No concluyente', 'Não conclusivo'],
  obsPqcText: ['With this result, the nightly measurement would count a site like this one as having basic PQC.', 'Con este resultado, la medición nocturna contaría un sitio como este entre los que tienen PQC básico.', 'Com este resultado, a medição noturna contaria um site como este entre os que têm PQC básica.'],
  obsNoText: ['With this result, the nightly measurement would count a site like this one as not having PQC.', 'Con este resultado, la medición nocturna contaría un sitio como este entre los que no tienen PQC.', 'Com este resultado, a medição noturna contaria um site como este entre os que não têm PQC.'],
  obsMaybeText: ['The nightly measurement offers X25519MLKEM768 only: a site like this one may not be counted as having PQC.', 'La medición nocturna ofrece solo X25519MLKEM768: un sitio como este puede no contarse entre los que tienen PQC.', 'A medição noturna oferece apenas X25519MLKEM768: um site como este pode não ser contado entre os que têm PQC.'],
  obsNoneText: ['The nightly measurement needs a verified identity and a readable answer: a site like this one would not reach a conclusive result.', 'La medición nocturna necesita una identidad verificada y una respuesta legible: un sitio como este no llegaría a un resultado concluyente.', 'A medição noturna precisa de uma identidade verificada e de uma resposta legível: um site como este não chegaria a um resultado conclusivo.'],
  quick: ['This is a quick check, from one place and at one moment, not the verified measurement behind the observatory. What your site negotiates is shown here only: it is not stored, not published and does not enter any figure.',
    'Este es un chequeo rápido, desde un solo lugar y en un solo momento, no la medición verificada del observatorio. Lo que negocia su sitio se muestra solo acá: no se guarda, no se publica y no entra en ninguna cifra.',
    'Esta é uma verificação rápida, de um só lugar e em um só momento, não a medição verificada do observatório. O que o seu site negocia é mostrado apenas aqui: não é guardado, não é publicado e não entra em nenhum número.'],
  cmpTitle: ['Against the published figures', 'Frente a las cifras publicadas', 'Diante dos números publicados'],
  cmpInfra: ['Measured websites that negotiate a post-quantum key exchange: {0} of {1} on shared infrastructure ({2}) and {3} of {4} on infrastructure that is not shared ({5}).',
    'Sitios web medidos que negocian un intercambio de claves post-cuántico: {0} de {1} en infraestructura compartida ({2}) y {3} de {4} en infraestructura no compartida ({5}).',
    'Sites medidos que negociam uma troca de chaves pós-quântica: {0} de {1} em infraestrutura compartilhada ({2}) e {3} de {4} em infraestrutura não compartilhada ({5}).'],
  cmpCountry: ['Country', 'País', 'País'], cmpSector: ['Industry', 'Industria', 'Setor'], cmpChoose: ['Choose…', 'Elegir…', 'Escolher…'],
  cmpLine: ['{0}: {1} of {2} measured websites ({3}); {4} of those {1} are on shared infrastructure.', '{0}: {1} de {2} sitios web medidos ({3}); {4} de esos {1} están en infraestructura compartida.', '{0}: {1} de {2} sites medidos ({3}); {4} desses {1} estão em infraestrutura compartilhada.'],
  cmpCare: ['Few sites or low coverage: read with care.', 'Pocos sitios o baja cobertura: leer con cuidado.', 'Poucos sites ou baixa cobertura: ler com cuidado.'],
  cmpNote: ['The figures count websites, not organizations. Edition of {0}.', 'Las cifras cuentan sitios web, no organizaciones. Edición del {0}.', 'Os números contam sites, não organizações. Edição de {0}.'],
  cmpMissing: ['The published figures could not be read.', 'No se pudieron leer las cifras publicadas.', 'Não foi possível ler os números publicados.'],
  report: ['Request a detailed, customized report', 'Solicitar informe detallado y personalizado', 'Solicitar relatório detalhado e personalizado'],
  aboutTitle: ['What this check does', 'Qué hace este chequeo', 'O que esta verificação faz'],
  about1: ['The page sends nothing about you or your site until you press «Check now». Then it sends our server the name of the site and the key carried in its address.',
    'La página no envía nada sobre usted ni sobre su sitio hasta que aprieta «Chequear ahora». Recién entonces le envía a nuestro servidor el nombre del sitio y la clave que lleva en su dirección.',
    'A página não envia nada sobre você nem sobre o seu site até você apertar «Verificar agora». Só então envia ao nosso servidor o nome do site e a chave que leva no seu endereço.'],
  about2: ['The server looks for the TXT record in the DNS. Without it, your site is not contacted.', 'El servidor busca el registro TXT en el DNS. Sin él, no se contacta a su sitio.', 'O servidor procura o registro TXT no DNS. Sem ele, o seu site não é contatado.'],
  about3: ['With it, the server opens two connections to port 443 of your site and reads how it answers a TLS 1.3 greeting; three if the certificate does not validate. It sends no web request and completes no session.',
    'Con él, el servidor abre dos conexiones al puerto 443 de su sitio y lee cómo responde a un saludo TLS 1.3; tres si el certificado no valida. No envía ninguna solicitud web ni completa ninguna sesión.',
    'Com ele, o servidor abre duas conexões à porta 443 do seu site e lê como ele responde a uma saudação TLS 1.3; três se o certificado não validar. Não envia nenhuma requisição web nem completa nenhuma sessão.'],
  about4: ['Of each request the server records the date and time, the IP address it came from, the name of the site and whether the check was made. It records neither the key nor what your site negotiates.',
    'De cada pedido el servidor registra la fecha y hora, la dirección IP desde la que llegó, el nombre del sitio y si el chequeo se hizo. No registra la clave ni lo que negocia su sitio.',
    'De cada pedido o servidor registra a data e a hora, o endereço IP de onde veio, o nome do site e se a verificação foi feita. Não registra a chave nem o que o seu site negocia.'],
  about5: ['I-314 S.A. uses that record for security and to prevent abuse of this tool, combines it with no other data and deletes it after 12 months. Questions or requests about it: contact@i-314.com.',
    'I-314 S.A. usa ese registro para seguridad y para prevenir el abuso de esta herramienta, no lo combina con otros datos y lo elimina a los 12 meses. Consultas o pedidos sobre él: contact@i-314.com.',
    'A I-314 S.A. usa esse registro para segurança e para prevenir o abuso desta ferramenta, não o combina com outros dados e o elimina após 12 meses. Dúvidas ou pedidos sobre ele: contact@i-314.com.'],
  about6: ['When you are done you can delete the TXT record. There is a limit of checks per hour for each site.', 'Cuando termine puede borrar el registro TXT. Hay un límite de chequeos por hora para cada sitio.', 'Quando terminar, você pode apagar o registro TXT. Há um limite de verificações por hora para cada site.']
};
const SECTORS = {FINTECH: ['Fintech', 'Fintech', 'Fintech'], BANKING: ['Banking', 'Banca', 'Bancos'], HEALTH: ['Healthcare', 'Salud', 'Saúde'], OIL_GAS: ['Oil & Gas', 'Oil & Gas', 'Oil & Gas'],
  GOV: ['Government', 'Gobierno', 'Governo'], ENERGY: ['Energy', 'Energía', 'Energia'], TELECOM: ['Telecom', 'Telco', 'Telecom'], TECH: ['Technology', 'Tecnología', 'Tecnologia']};

const t = (key, ...values) => (T[key] || T.failed)[at()].replace(/\{(\d)\}/g, (_, i) => values[i]);
const $ = id => document.getElementById(id);
const E = (tag, text, cls) => { const e = document.createElement(tag); if (text !== undefined) e.textContent = text; if (cls) e.className = cls; return e; };
const fmt = n => n.toLocaleString(LOCALES[at()]);
const pct = (n, d) => d ? `${(100 * n / d).toLocaleString(LOCALES[at()], {minimumFractionDigits: 1, maximumFractionDigits: 1})}%` : '–';
const day = (iso, time) => { const d = new Date(iso); return Number.isNaN(d.getTime()) ? iso : d.toLocaleString(LOCALES[at()], {timeZone: 'UTC', day: 'numeric', month: 'long', year: 'numeric', ...(time ? {hour: '2-digit', minute: '2-digit', hourCycle: 'h23'} : {})}); };

// The same rule as the service: ASCII, lower case, at least two labels, the last one not a number.
const HOST = /^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?$/, KEY = /^[0-9a-f]{32}$/;
function hostname(text) {
  const bare = text.trim().replace(/^[a-z][a-z0-9+.-]*:\/\//i, '').split(/[/?#]/)[0].replace(/^[^@]*@/, '').replace(/:\d*$/, '');
  let host = '';
  try { host = new URL(`https://${bare}`).hostname.replace(/\.$/, ''); } catch { /* not a name */ }
  return HOST.test(host) ? host : null;
}
async function record(domain, key) {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(`qmonitor-check:v1:${domain}:${key}`));
  return {name: `_qmonitor-check.${domain}`, value: 'qmonitor-check=' + [...new Uint8Array(digest)].map(b => b.toString(16).padStart(2, '0')).join('').slice(0, 40)};
}

// What is on screen. `message` and `result` are kept as data so that a change of language redraws them.
const state = {domain: null, key: null, record: null, busy: false, message: null, result: null, data: undefined, country: '', sector: ''};

function readAddress() {
  const p = new URLSearchParams(location.hash.slice(1)), d = hostname(p.get('d') || ''), k = p.get('k') || '';
  return d && KEY.test(k) ? {domain: d, key: k} : null;
}
function writeAddress() {
  const url = new URL(location.href);
  url.hash = state.domain ? new URLSearchParams({d: state.domain, k: state.key}).toString() : '';
  if (lang === 'en') url.searchParams.delete('lang'); else url.searchParams.set('lang', lang);
  try { history.replaceState(null, '', url); } catch { /* refused on some pages; the check still works */ }
}
async function open(domain, key) {
  Object.assign(state, {domain, key, record: null, message: null, result: null});
  state.record = await record(domain, key); writeAddress(); paint();
}
async function start() {
  const domain = hostname($('domain').value);
  $('domainError').hidden = Boolean(domain); $('domainError').textContent = domain ? '' : t('errDomain');
  if (!domain) return;
  $('domain').value = domain;
  await open(domain, domain === state.domain ? state.key : [...crypto.getRandomValues(new Uint8Array(16))].map(b => b.toString(16).padStart(2, '0')).join(''));
  // The focus goes to the title of the step, not to its button: the key that brought the person here must not start a check.
  $('s2Title').focus(); $('step2').scrollIntoView({behavior: 'smooth', block: 'nearest'});
}
function reset() {
  Object.assign(state, {domain: null, key: null, record: null, message: null, result: null});
  writeAddress(); $('domain').value = ''; paint(); $('domain').focus();
}
async function run() {
  if (state.busy || !state.domain) return;
  Object.assign(state, {busy: true, result: null, message: {key: 'working'}}); paint();
  let body;
  try {
    const answer = await fetch('api/run', {method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({domain: state.domain, key: state.key}), cache: 'no-store', credentials: 'omit', referrerPolicy: 'no-referrer'});
    body = await answer.json();
  } catch { body = {error: 'failed'}; }
  state.busy = false;
  if (body.error === 'not_verified') { if (body.record) state.record = body.record; state.message = {key: body.dns === 'authoritative' ? 'notYetZone' : 'notYetResolver', bad: true}; }
  else if (body.error || !body.key_exchange) state.message = {key: T[body.error] ? body.error : 'failed', bad: true};
  else { state.message = null; state.result = body; published(); }
  paint();
  if (state.result) $('result').scrollIntoView({behavior: 'smooth', block: 'start'});
}

function finding(title, kind, mark, badge, value, text) {
  const row = E('div', undefined, 'finding'), mood = E('span', undefined, `badge ${kind}`), body = E('div');
  const sign = E('i', mark); sign.setAttribute('aria-hidden', 'true'); mood.append(sign, E('span', badge));
  body.append(mood); if (value) body.append(' ', E('span', `· ${value}`, 'value'));
  row.append(E('h3', title), body, E('p', text));
  return row;
}
function findings(r) {
  const x = r.key_exchange, c = r.certificate, tls = r.tls, out = [], version = tls.version.replace('TLSv', 'TLS ');
  const kex = {hybrid: ['good', '✓', 'kexHybrid'], other_hybrid: ['warn', '!', 'kexOther'], classical: ['warn', '!', 'kexClassic'], no_tls13: ['warn', '!', 'kexOld']}[x.result] || ['none', '?', 'kexNone'];
  out.push(finding(t('kex'), kex[0], kex[1], t(kex[2]), x.group, t(`${kex[2]}Text`, x.group)));
  const sig = c ? {pqc: ['good', '✓', 'sigPqc'], small: ['warn', '!', 'sigSmall'], large: ['warn', '!', 'sigLarge'], weak: ['warn', '!', 'sigWeak']}[c.status] || ['none', '?', 'sigUnlisted'] : ['none', '?', 'sigNone'];
  out.push(finding(t('sig'), sig[0], sig[1], t(sig[2]), c && c.key, t(`${sig[2]}Text`)));
  out.push(tls.certificate_valid
    ? finding(t('tls'), 'good', '✓', t('tlsValid'), version, t('tlsValidText', version, c ? day(c.not_after) : '–'))
    : finding(t('tls'), 'warn', '!', t('tlsInvalid'), version, t('tlsInvalidText', version, t(T[tls.certificate_error] ? tls.certificate_error : 'not_valid'))));
  const obs = {pqc: ['good', '✓', 'obsPqc'], no_pqc: ['warn', '!', 'obsNo'], uncertain: ['none', '?', 'obsMaybe']}[r.observatory] || ['none', '?', 'obsNone'];
  out.push(finding(t('obs'), obs[0], obs[1], t(obs[2]), '', t(`${obs[2]}Text`)));
  return out;
}

// The published aggregates of the dashboard: the same file anybody can download from it. Read once, with the first result.
function published() {
  if (state.data !== undefined || state.loading) return;
  state.loading = true;
  fetch('../qmonitor-tls-aggregates.json', {cache: 'no-cache', credentials: 'omit'}).then(r => r.status === 200 ? r.json() : null).catch(() => null)
    .then(d => { state.data = d && d.infra && d.algorithms && d.country && d.sector ? d : null; if (state.result) compare(); });
}
function compare() {
  const D = state.data, box = $('compare'); box.replaceChildren();
  if (!D) { if (D === null) box.append(E('p', t('cmpMissing'), 'note')); return; }
  const s = D.infra.shared, o = D.infra.other;
  box.append(E('p', t('cmpInfra', fmt(s.pqc), fmt(s.valid), pct(s.pqc, s.valid), fmt(o.pqc), fmt(o.valid), pct(o.pqc, o.valid))));
  const dist = Object.entries(D.algorithms.signature || {}), total = dist.reduce((n, [, v]) => n + v, 0);
  if (total) box.append(E('p', t('sigAll', fmt(dist.filter(([k]) => /^ml-?dsa/i.test(k)).reduce((n, [, v]) => n + v, 0)), fmt(total))));
  let names; try { names = new Intl.DisplayNames([LOCALES[at()]], {type: 'region'}); } catch { names = null; }
  const country = k => { try { return (names && names.of(k)) || D.countries[k] || k; } catch { return D.countries[k] || k; } };
  const picker = (label, id, options, chosen) => {
    const wrap = E('label', label), select = E('select'); select.id = id;
    select.append(new Option(t('cmpChoose'), ''), ...options.sort((a, b) => a[1].localeCompare(b[1], LOCALES[at()])).map(([k, name]) => new Option(name, k)));
    select.value = chosen; select.addEventListener('change', () => { state[id === 'cmpCountry' ? 'country' : 'sector'] = select.value; compare(); });
    wrap.append(select); return wrap;
  };
  const row = E('div', undefined, 'row');
  row.append(picker(t('cmpCountry'), 'cmpCountry', Object.keys(D.country).map(k => [k, country(k)]), state.country),
    picker(t('cmpSector'), 'cmpSector', Object.keys(D.sector).map(k => [k, (SECTORS[k] || [k, k, k])[at()]]), state.sector));
  box.append(row);
  for (const [v, name] of [[D.country[state.country], state.country && country(state.country)], [D.sector[state.sector], state.sector && (SECTORS[state.sector] || [])[at()]]]) {
    if (!v) continue;
    const care = v.pqc < D.minimum || 100 * v.valid / v.scope < D.low_coverage_pct;
    box.append(E('p', t('cmpLine', name, fmt(v.pqc), fmt(v.valid), pct(v.pqc, v.valid), fmt(v.hybrid_shared)) + (care ? ` ${t('cmpCare')}` : '')));
  }
  box.append(E('p', t('cmpNote', day(D.cut_utc)), 'note'));
}

function paint() {
  document.documentElement.lang = lang; document.title = t('docTitle');
  for (const b of document.querySelectorAll('.langs button')) b.setAttribute('aria-pressed', String(b.dataset.lang === lang));
  for (const e of document.querySelectorAll('[data-t]')) e.textContent = t(e.dataset.t);
  for (const a of document.querySelectorAll('header a')) a.setAttribute('href', lang === 'en' ? '../' : `../?lang=${lang}`);
  $('proto').hidden = !['127.0.0.1', 'localhost', '[::1]'].includes(location.hostname);
  $('step2').hidden = !state.record; $('run').disabled = state.busy;
  if (state.record) { $('recName').textContent = state.record.name; $('recValue').textContent = state.record.value; }
  const m = state.message, status = $('status');
  status.hidden = !m; status.textContent = m ? t(m.key) : ''; status.className = m && m.bad ? 'msg bad' : 'msg';
  const r = state.result; $('result').hidden = !r;
  if (r) { $('measured').textContent = t('measured', r.domain, r.address, day(r.checked_at, true)); $('findings').replaceChildren(...findings(r)); compare(); }
}

for (const b of document.querySelectorAll('.langs button')) b.addEventListener('click', () => { if (LANGS.includes(b.dataset.lang)) { lang = b.dataset.lang; writeAddress(); paint(); } });
for (const b of document.querySelectorAll('button.copy')) b.addEventListener('click', async () => {
  try { await navigator.clipboard.writeText($(b.dataset.copy).textContent); b.textContent = t('copied'); setTimeout(() => { b.textContent = t('copy'); }, 1600); }
  catch { getSelection().selectAllChildren($(b.dataset.copy)); }
});
$('start').addEventListener('click', start); $('run').addEventListener('click', run); $('reset').addEventListener('click', reset);
$('domain').addEventListener('keydown', e => { if (e.key === 'Enter') { e.preventDefault(); if (!e.repeat) start(); } });
addEventListener('hashchange', () => { const a = readAddress(); if (a && (a.domain !== state.domain || a.key !== state.key)) { $('domain').value = a.domain; open(a.domain, a.key); } });
paint();
const first = readAddress(); if (first) { $('domain').value = first.domain; open(first.domain, first.key); }
