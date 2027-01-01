// Q-MONITOR-314 · self-check page. No library, no storage: the host and the key of a check live in the address of
// the page, after the #, which a browser never sends to a server. The only request with data is the POST of run();
// from the badge's own button it also says that a badge is asked for (what is kept then: badge.py).
// A certificate pasted for an internal system is read by the page itself and goes into no request at all; the same
// holds for the examples and for the margin calculator.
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
  lead: ['See what your website negotiates today: whether its key exchange is post-quantum and which key proves its identity. This tool analyses your own domains, not those of third parties: that is why it asks for a TXT record in the DNS of the domain.',
    'Vea qué negocia hoy su sitio web: si el intercambio de claves es post-cuántico y con qué clave prueba su identidad. La herramienta analiza dominios propios, no de terceros: por eso pide un registro TXT en el DNS del dominio.',
    'Veja o que o seu site negocia hoje: se a troca de chaves é pós-quântica e com que chave ele prova sua identidade. A ferramenta analisa domínios próprios, não de terceiros: por isso pede um registro TXT no DNS do domínio.'],
  s1Title: ['1 · Your site', '1 · Su sitio', '1 · O seu site'],
  s1Label: ['Name of the site, as people visit it', 'Nombre del sitio, tal como se lo visita', 'Nome do site, tal como é visitado'],
  s1Button: ['Continue', 'Continuar', 'Continuar'],
  s1Hint: ['Only the name, such as www.example.org. The check is made for exactly that name, and it has to be a domain of yours: the next step asks for a TXT record in its DNS.', 'Solo el nombre, como www.example.org. El chequeo se hace exactamente para ese nombre, y tiene que ser un dominio suyo: el paso siguiente pide un registro TXT en su DNS.', 'Apenas o nome, como www.example.org. A verificação é feita exatamente para esse nome, e tem de ser um domínio seu: o passo seguinte pede um registro TXT no DNS dele.'],
  errDomain: ['That does not look like the name of a site. Write it like www.example.org.', 'Eso no parece el nombre de un sitio. Escríbalo como www.example.org.', 'Isso não parece o nome de um site. Escreva como www.example.org.'],
  s2Title: ['2 · Show that it is yours', '2 · Demuestre que es suyo', '2 · Mostre que é seu'],
  s2Text: ['Add this record to the DNS of your domain. Whoever can do that controls the name of the site, and that is all we ask for. It is how we know the domain is yours: the site of a third party is neither contacted nor analysed.',
    'Agregue este registro en el DNS de su dominio. Quien puede hacerlo controla el nombre del sitio, y es lo único que pedimos. Así sabemos que el dominio es suyo: el sitio de un tercero no se contacta ni se analiza.',
    'Adicione este registro ao DNS do seu domínio. Quem pode fazer isso controla o nome do site, e é só o que pedimos. É assim que sabemos que o domínio é seu: o site de um terceiro não é contatado nem analisado.'],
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
  notYetZone: ['We do not see the record yet; we asked the name servers of your domain. A new record can take a few minutes to appear. Check that name and value are exactly the ones above. If the domain is not yours, this tool cannot analyse it.',
    'Todavía no vemos el registro; lo consultamos en los servidores de nombres de su dominio. Un registro nuevo puede tardar unos minutos en aparecer. Revise que nombre y valor sean exactamente los de arriba. Si el dominio no es suyo, esta herramienta no puede analizarlo.',
    'Ainda não vemos o registro; consultamos os servidores de nomes do seu domínio. Um registro novo pode levar alguns minutos para aparecer. Confira se nome e valor são exatamente os de cima. Se o domínio não é seu, esta ferramenta não pode analisá-lo.'],
  notYetResolver: ['We do not see the record yet; the name servers of your domain could not be asked, so a public resolver was. A new record can take longer to appear there. Check that name and value are exactly the ones above. If the domain is not yours, this tool cannot analyse it.',
    'Todavía no vemos el registro; no se pudo consultar a los servidores de nombres de su dominio, así que se consultó a un resolvedor público. Un registro nuevo puede tardar más en aparecer ahí. Revise que nombre y valor sean exactamente los de arriba. Si el dominio no es suyo, esta herramienta no puede analizarlo.',
    'Ainda não vemos o registro; não foi possível consultar os servidores de nomes do seu domínio, então consultou-se um resolvedor público. Um registro novo pode demorar mais para aparecer ali. Confira se nome e valor são exatamente os de cima. Se o domínio não é seu, esta ferramenta não pode analisá-lo.'],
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
  kexOtherText: ['Offered every ML-KEM group, your site asked for {0}: the keys of the session are agreed with ML-KEM, so the exchange is post-quantum. The group offered first was X25519MLKEM768, which your site did not take.',
    'Se le ofrecieron todos los grupos ML-KEM y su sitio pidió {0}: las claves de la sesión se acuerdan con ML-KEM, así que el intercambio es post-cuántico. El primer grupo ofrecido era X25519MLKEM768, y su sitio no lo tomó.',
    'Foram oferecidos todos os grupos ML-KEM e o seu site pediu {0}: as chaves da sessão são acordadas com ML-KEM, portanto a troca é pós-quântica. O primeiro grupo oferecido era X25519MLKEM768, e o seu site não o aceitou.'],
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
  obsPqc: ['With PQC', 'Con PQC', 'Com PQC'], obsNo: ['Without PQC', 'Sin PQC', 'Sem PQC'], obsNone: ['Not conclusive', 'No concluyente', 'Não conclusivo'],
  obsPqcText: ['With this result, the nightly measurement would count a site like this one as having basic PQC.', 'Con este resultado, la medición nocturna contaría un sitio como este entre los que tienen PQC básico.', 'Com este resultado, a medição noturna contaria um site como este entre os que têm PQC básica.'],
  obsNoText: ['With this result, the nightly measurement would count a site like this one as not having PQC.', 'Con este resultado, la medición nocturna contaría un sitio como este entre los que no tienen PQC.', 'Com este resultado, a medição noturna contaria um site como este entre os que não têm PQC.'],
  obsNoneText: ['The nightly measurement needs a verified identity and a readable answer: a site like this one would not reach a conclusive result.', 'La medición nocturna necesita una identidad verificada y una respuesta legible: un sitio como este no llegaría a un resultado concluyente.', 'A medição noturna precisa de uma identidade verificada e de uma resposta legível: um site como este não chegaria a um resultado conclusivo.'],
  quick: ['This is a quick check, from one place and at one moment, not the verified measurement behind the observatory. What your site negotiates is shown here only: it is not stored, not published and does not enter any figure. The one exception is a badge, if you ask for one.',
    'Este es un chequeo rápido, desde un solo lugar y en un solo momento, no la medición verificada del observatorio. Lo que negocia su sitio se muestra solo acá: no se guarda, no se publica y no entra en ninguna cifra. La única excepción es una insignia, si usted la pide.',
    'Esta é uma verificação rápida, de um só lugar e em um só momento, não a medição verificada do observatório. O que o seu site negocia é mostrado apenas aqui: não é guardado, não é publicado e não entra em nenhum número. A única exceção é um selo, se você o pedir.'],
  cmpTitle: ['Against the published figures', 'Frente a las cifras publicadas', 'Diante dos números publicados'],
  cmpInfra: ['Measured websites that negotiate a post-quantum key exchange: {0} of {1} on shared infrastructure ({2}) and {3} of {4} on infrastructure that is not shared ({5}).',
    'Sitios web medidos que negocian un intercambio de claves post-cuántico: {0} de {1} en infraestructura compartida ({2}) y {3} de {4} en infraestructura no compartida ({5}).',
    'Sites medidos que negociam uma troca de chaves pós-quântica: {0} de {1} em infraestrutura compartilhada ({2}) e {3} de {4} em infraestrutura não compartilhada ({5}).'],
  cmpCountry: ['Country', 'País', 'País'], cmpSector: ['Industry', 'Industria', 'Setor'], cmpChoose: ['Choose…', 'Elegir…', 'Escolher…'],
  cmpLine: ['{0}: {1} of {2} measured websites ({3}); {4} of those {1} are on shared infrastructure.', '{0}: {1} de {2} sitios web medidos ({3}); {4} de esos {1} están en infraestructura compartida.', '{0}: {1} de {2} sites medidos ({3}); {4} desses {1} estão em infraestrutura compartilhada.'],
  cmpCare: ['Few sites or low coverage: read with care.', 'Pocos sitios o baja cobertura: leer con cuidado.', 'Poucos sites ou baixa cobertura: ler com cuidado.'],
  cmpNote: ['The figures count websites, not organizations. Edition of {0}.', 'Las cifras cuentan sitios web, no organizaciones. Edición del {0}.', 'Os números contam sites, não organizações. Edição de {0}.'],
  cmpMissing: ['The published figures could not be read.', 'No se pudieron leer las cifras publicadas.', 'Não foi possível ler os números publicados.'],
  certTitle: ['Internal systems: read a certificate', 'Sistemas internos: analice un certificado', 'Sistemas internos: analise um certificado'],
  certLead: ['For a system that cannot be reached from the Internet, or when you cannot change the DNS. Paste its certificate in PEM format or choose the file. It is read in your browser: it is not sent to any server and it is not stored.',
    'Para un sistema que no se alcanza desde Internet, o cuando no puede cambiar el DNS. Pegue su certificado en formato PEM o elija el archivo. Se lee en su navegador: no se envía a ningún servidor ni se guarda.',
    'Para um sistema que não se alcança pela Internet, ou quando você não pode alterar o DNS. Cole o certificado em formato PEM ou escolha o arquivo. Ele é lido no seu navegador: não é enviado a nenhum servidor nem guardado.'],
  certLabel: ['Certificate (PEM)', 'Certificado (PEM)', 'Certificado (PEM)'],
  certRun: ['Read certificate', 'Analizar certificado', 'Analisar certificado'], certPick: ['Choose file…', 'Elegir archivo…', 'Escolher arquivo…'], certClear: ['Clear', 'Borrar', 'Limpar'],
  certHint: ['A certificate shows the identity of a system, not its key exchange: that is only seen in a connection.', 'Un certificado muestra la identidad de un sistema, no su intercambio de claves: eso solo se ve en una conexión.', 'Um certificado mostra a identidade de um sistema, não a sua troca de chaves: isso só se vê em uma conexão.'],
  certPrivate: ['That is a private key: never paste one into a website. It did not leave your browser and the field was emptied. Paste the certificate, which starts with -----BEGIN CERTIFICATE-----.',
    'Eso es una clave privada: no la pegue nunca en un sitio web. No salió de su navegador y el campo se vació. Pegue el certificado, que empieza con -----BEGIN CERTIFICATE-----.',
    'Isso é uma chave privada: nunca a cole em um site. Ela não saiu do seu navegador e o campo foi esvaziado. Cole o certificado, que inicia com -----BEGIN CERTIFICATE-----.'],
  certNone: ['No certificate in PEM format was found. It starts with -----BEGIN CERTIFICATE-----.', 'No se encontró un certificado en formato PEM. Empieza con -----BEGIN CERTIFICATE-----.', 'Nenhum certificado em formato PEM foi encontrado. Ele inicia com -----BEGIN CERTIFICATE-----.'],
  certBroken: ['The certificate could not be read: it is incomplete or damaged.', 'No se pudo leer el certificado: está incompleto o dañado.', 'Não foi possível ler o certificado: está incompleto ou danificado.'],
  certBig: ['Too large to be a certificate.', 'Demasiado grande para ser un certificado.', 'Grande demais para ser um certificado.'],
  certHead: ['What the certificate declares', 'Qué declara el certificado', 'O que o certificado declara'],
  certFor: ['Certificate for: {0}', 'Certificado para: {0}', 'Certificado para: {0}'], certMore: ['and {0} more', 'y {0} más', 'e mais {0}'], certNoName: ['(it carries no names)', '(no lleva nombres)', '(não traz nomes)'],
  certFirst: ['{0} certificates were pasted; the first one was read.', 'Se pegaron {0} certificados; se leyó el primero.', 'Foram colados {0} certificados; o primeiro foi lido.'],
  certCa: ['This is the certificate of an authority, not the one of a site or system.', 'Este es el certificado de una autoridad, no el de un sitio o sistema.', 'Este é o certificado de uma autoridade, não o de um site ou sistema.'],
  certSelf: ['Issuer and holder are the same: it is self-signed.', 'Emisor y titular son el mismo: es autofirmado.', 'Emissor e titular são o mesmo: é autoassinado.'],
  life: ['Validity', 'Vigencia', 'Validade'],
  lifeGood: ['In force', 'Vigente', 'Vigente'], lifeOver: ['Expired', 'Vencido', 'Vencido'], lifeEarly: ['Not in force yet', 'Todavía no rige', 'Ainda não vigora'],
  lifeGoodText: ['In force from {0} until {1}.', 'Rige desde el {0} hasta el {1}.', 'Vigora de {0} até {1}.'],
  lifeOverText: ['It expired on {1}.', 'Venció el {1}.', 'Venceu em {1}.'],
  lifeEarlyText: ['It will be in force from {0}.', 'Regirá desde el {0}.', 'Vigorará a partir de {0}.'],
  certNote: ['This is what the pasted certificate declares. The page does not verify who issued it or which system uses it, and it is not the verified measurement behind the observatory. Nothing was sent or stored.',
    'Esto es lo que declara el certificado pegado. La página no verifica quién lo emitió ni qué sistema lo usa, y no es la medición verificada del observatorio. No se envió ni se guardó nada.',
    'Isto é o que o certificado colado declara. A página não verifica quem o emitiu nem que sistema o usa, e não é a medição verificada do observatório. Nada foi enviado nem guardado.'],
  next: ['Next step', 'Próximo paso', 'Próximo passo'],
  kexClassicNext: ['Turn on the hybrid group X25519MLKEM768 where TLS ends for your site. It needs TLS 1.3 and a library with ML-KEM, such as OpenSSL 3.5 or later. If a provider ends TLS for you (a content network, a load balancer, a hosting service), the change is theirs: ask them for it.',
    'Active el grupo híbrido X25519MLKEM768 donde termina el TLS de su sitio. Hace falta TLS 1.3 y una biblioteca con ML-KEM, como OpenSSL 3.5 o posterior. Si el TLS lo termina un proveedor (una red de distribución, un balanceador, un servicio de hosting), el cambio es de ellos: pídaselo.',
    'Ative o grupo híbrido X25519MLKEM768 onde termina o TLS do seu site. É preciso TLS 1.3 e uma biblioteca com ML-KEM, como o OpenSSL 3.5 ou posterior. Se um provedor termina o TLS por você (uma rede de distribuição, um balanceador, um serviço de hospedagem), a mudança é dele: peça.'],
  kexOtherNext: ['Nothing is required. Consider accepting X25519MLKEM768 as well: it is the one RFC 10024 marks as recommended, and a client that offers no other ML-KEM group gets no post-quantum exchange from a server that does not accept it.',
    'No hace falta nada. Considere aceptar también X25519MLKEM768: es el que la RFC 10024 marca como recomendado, y un cliente que no ofrece otro grupo ML-KEM no obtiene un intercambio post-cuántico de un servidor que no lo acepta.',
    'Nada é necessário. Considere aceitar também X25519MLKEM768: é o que a RFC 10024 marca como recomendado, e um cliente que não oferece outro grupo ML-KEM não obtém uma troca pós-quântica de um servidor que não o aceita.'],
  kexOldNext: ['Turn on TLS 1.3 first; the hybrid group comes after it.', 'Active primero TLS 1.3; el grupo híbrido viene después.', 'Ative primeiro o TLS 1.3; o grupo híbrido vem depois.'],
  kexNoneNext: ['Run the check again. If the answer repeats, something in front of the site (a firewall, a load balancer) may be dropping the greetings it does not know: review it with whoever runs it.',
    'Repita el chequeo. Si la respuesta se repite, algo delante del sitio (un firewall, un balanceador) puede estar descartando los saludos que no conoce: revíselo con quien lo administra.',
    'Repita a verificação. Se a resposta se repetir, algo na frente do site (um firewall, um balanceador) pode estar descartando as saudações que não conhece: revise com quem o administra.'],
  sigSmallNext: ['Replace the certificate before 31 December 2027 with one whose key stays allowed after that date: P-384, or RSA of 2048 bits or more. That takes you to 2032 and no further: keep the move to ML-DSA in your plan.',
    'Renueve el certificado antes del 31 de diciembre de 2027 con una clave que siga admitida después de esa fecha: P-384, o RSA de 2048 bits o más. Eso lo lleva hasta 2032 y no más allá: mantenga en su plan el paso a ML-DSA.',
    'Renove o certificado antes de 31 de dezembro de 2027 com uma chave que continue admitida depois dessa data: P-384, ou RSA de 2048 bits ou mais. Isso leva você até 2032 e não além: mantenha no seu plano a passagem para ML-DSA.'],
  sigLargeNext: ['Nothing urgent. Put the move to an ML-DSA certificate in your plan, to be completed before the end of 2032, and ask whoever issues your certificates when they will offer one.',
    'Nada urgente. Ponga en su plan el paso a un certificado ML-DSA, a completar antes de fin de 2032, y pregunte a quien emite sus certificados cuándo lo ofrecerá.',
    'Nada urgente. Coloque no seu plano a passagem para um certificado ML-DSA, a concluir antes do fim de 2032, e pergunte a quem emite os seus certificados quando o oferecerá.'],
  sigWeakNext: ['Replace this key now, with RSA of 2048 bits or more, or with P-384.', 'Reemplace esta clave ahora, por RSA de 2048 bits o más, o por P-384.', 'Substitua esta chave agora, por RSA de 2048 bits ou mais, ou por P-384.'],
  sigUnlistedNext: ['Find out which algorithm this key uses and look for it among the NIST dates of the dashboard, under «News & deadlines».',
    'Averigüe qué algoritmo usa esta clave y búsquelo entre las fechas de NIST del tablero, en «Noticias y plazos».',
    'Descubra que algoritmo esta chave usa e procure-o entre as datas do NIST no painel, em «Notícias e prazos».'],
  tlsInvalidNext: ['Fix the certificate before anything else: browsers warn their users about it, and the nightly measurement does not count a site whose identity it cannot verify.',
    'Corrija el certificado antes que nada: los navegadores advierten de él a sus usuarios, y la medición nocturna no cuenta un sitio cuya identidad no puede verificar.',
    'Corrija o certificado antes de mais nada: os navegadores alertam os usuários sobre ele, e a medição noturna não conta um site cuja identidade não consegue verificar.'],
  lifeOverNext: ['Replace it, and take the occasion to choose the key.', 'Renuévelo, y aproveche la renovación para elegir la clave.', 'Renove-o, e aproveite a renovação para escolher a chave.'],
  exampleButton: ['See an example', 'Ver un ejemplo', 'Ver um exemplo'],
  exampleNote: ['Example: this is not the measurement of any site. It shows what you would see for a site that has not started yet. Nothing was sent.',
    'Ejemplo: no es la medición de ningún sitio. Muestra lo que vería para un sitio que todavía no empezó. No se envió nada.',
    'Exemplo: não é a medição de nenhum site. Mostra o que você veria para um site que ainda não começou. Nada foi enviado.'],
  certExampleNote: ['Example: this is not a real certificate. Nothing was sent.', 'Ejemplo: no es un certificado real. No se envió nada.', 'Exemplo: não é um certificado real. Nada foi enviado.'],
  print: ['Print or save as PDF', 'Imprimir o guardar como PDF', 'Imprimir ou salvar como PDF'],
  printLine: ['Printed from qmonitor.i-314.com/check on {0} UTC. A quick check or a sum made in the browser, not the verified measurement behind the observatory.',
    'Impreso desde qmonitor.i-314.com/check el {0} UTC. Un chequeo rápido o una cuenta hecha en el navegador, no la medición verificada del observatorio.',
    'Impresso de qmonitor.i-314.com/check em {0} UTC. Uma verificação rápida ou uma conta feita no navegador, não a medição verificada do observatório.'],
  planTitle: ['Will you be on time? Work out your margin', '¿Llega a tiempo? Calcule su margen', 'Chega a tempo? Calcule a sua margem'],
  planLead: ['Two numbers of your organization against an official date: how long the migration would take, and for how long what you protect today must stay secret.',
    'Dos números de su organización frente a un plazo oficial: cuánto le llevaría la migración y por cuánto tiempo debe seguir secreto lo que hoy protege.',
    'Dois números da sua organização diante de um prazo oficial: quanto tempo a migração levaria e por quanto tempo deve continuar secreto o que você protege hoje.'],
  planY: ['Years the migration would take', 'Años que llevaría la migración', 'Anos que a migração levaria'],
  planX: ['Years your information must stay secret', 'Años que su información debe seguir secreta', 'Anos que a sua informação deve continuar secreta'],
  planZ: ['Date to plan against', 'Plazo de referencia', 'Prazo de referência'], planOwn: ['Year', 'Año', 'Ano'],
  planHint: ['The dates are the ones under «News & deadlines» in the dashboard, with their sources. A year given without a day is counted from its first day.',
    'Los plazos son los de «Noticias y plazos» del tablero, con sus fuentes. Un año dado sin día se cuenta desde su primer día.',
    'Os prazos são os de «Notícias e prazos» do painel, com as suas fontes. Um ano dado sem dia é contado a partir do seu primeiro dia.'],
  planBad: ['Write whole years: from 1 to 50 for the migration, from 0 to 100 for the secrecy.', 'Escriba años enteros: de 1 a 50 para la migración, de 0 a 100 para el secreto.', 'Escreva anos inteiros: de 1 a 50 para a migração, de 0 a 100 para o sigilo.'],
  planBadYear: ['Write a year between {0} and 2100.', 'Escriba un año entre {0} y 2100.', 'Escreva um ano entre {0} e 2100.'],
  planHead: ['Your margin', 'Su margen', 'A sua margem'],
  planFor: ['Migration: {0} · secrecy: {1} · date: {2} · worked out on {3}', 'Migración: {0} · secreto: {1} · plazo: {2} · calculado el {3}', 'Migração: {0} · sigilo: {1} · prazo: {2} · calculado em {3}'],
  planA: ['Migration against the date', 'Migración frente al plazo', 'Migração diante do prazo'],
  planOk: ['On time', 'A tiempo', 'No prazo'], planLate: ['Late', 'Fuera de plazo', 'Fora do prazo'],
  planOkText: ['Starting today, a migration of {0} ends on {1}. The date chosen is {2}: you have {3} to spare, and {4} is the last day to start.',
    'Si empieza hoy, una migración de {0} termina el {1}. El plazo elegido es el {2}: le sobran {3}, y el {4} es el último día para empezar.',
    'Começando hoje, uma migração de {0} termina em {1}. O prazo escolhido é {2}: sobram {3}, e {4} é o último dia para começar.'],
  planLateText: ['Starting today, a migration of {0} ends on {1}: {3} after the date chosen, {2}. To arrive on time it had to start by {4}.',
    'Si empieza hoy, una migración de {0} termina el {1}: {3} después del plazo elegido, el {2}. Para llegar a tiempo había que empezar antes del {4}.',
    'Começando hoje, uma migração de {0} termina em {1}: {3} depois do prazo escolhido, {2}. Para chegar a tempo era preciso começar antes de {4}.'],
  planLateNext: ['Shorten the migration or bring forward its most exposed parts. The key exchange goes first: traffic already recorded cannot be protected afterwards.',
    'Acorte la migración o adelante sus partes más expuestas. El intercambio de claves va primero: el tráfico ya grabado no se puede proteger después.',
    'Encurte a migração ou antecipe as suas partes mais expostas. A troca de chaves vem primeiro: o tráfego já gravado não pode ser protegido depois.'],
  planB: ['Secrecy of what travels meanwhile', 'Secreto de lo que viaja mientras tanto', 'Sigilo do que trafega enquanto isso'],
  planIn: ['Within the date', 'Dentro del plazo', 'Dentro do prazo'], planOut: ['Beyond the date', 'Más allá del plazo', 'Além do prazo'],
  planInText: ['What travels under a classical key exchange until the migration ends must stay secret until {0}. That is before the date chosen, {1}.',
    'Lo que viaje con intercambio de claves clásico hasta que termine la migración debe seguir secreto hasta el {0}. Eso es antes del plazo elegido, el {1}.',
    'O que trafegar com troca de chaves clássica até o fim da migração deve continuar secreto até {0}. Isso é antes do prazo escolhido, {1}.'],
  planOutText: ['What travels under a classical key exchange until the migration ends must stay secret until {0}: {2} beyond the date chosen, {1}. Whoever records that traffic can keep it, and read it once a quantum computer able to break that exchange exists.',
    'Lo que viaje con intercambio de claves clásico hasta que termine la migración debe seguir secreto hasta el {0}: {2} más allá del plazo elegido, el {1}. Quien grabe ese tráfico puede guardarlo, y leerlo cuando exista una computadora cuántica capaz de romper ese intercambio.',
    'O que trafegar com troca de chaves clássica até o fim da migração deve continuar secreto até {0}: {2} além do prazo escolhido, {1}. Quem gravar esse tráfego pode guardá-lo, e lê-lo quando existir um computador quântico capaz de quebrar tal troca.'],
  planOutNext: ['Start with the key exchange: it protects from the day it is turned on, and it is the part that cannot be repaired later. Check above whether your site already negotiates it.',
    'Empiece por el intercambio de claves: protege desde el día en que se activa, y es lo que no se puede reparar después. Chequee arriba si su sitio ya lo negocia.',
    'Comece pela troca de chaves: ela protege desde o dia em que é ativada, e é o que não se pode reparar depois. Verifique acima se o seu site já a negocia.'],
  planNote: ['This is the sum known as Mosca’s inequality: when the years of secrecy (X) plus the years of the migration (Y) exceed the years left (Z), there is exposure. Here Z runs to an official date. Official dates are not a forecast of when a quantum computer able to break today’s public-key cryptography will exist: they are the dates by which the authorities ask to have stopped using it. The sum is made in your browser: what you type is not sent or stored.',
    'Es la cuenta conocida como desigualdad de Mosca: cuando los años de secreto (X) más los de la migración (Y) superan los que quedan (Z), hay exposición. Aquí Z llega hasta un plazo oficial. Los plazos oficiales no son un pronóstico de cuándo existirá una computadora cuántica capaz de romper la criptografía de clave pública actual: son las fechas en que las autoridades piden haber dejado de usarla. La cuenta se hace en su navegador: lo que escriba no se envía ni se guarda.',
    'É a conta conhecida como desigualdade de Mosca: quando os anos de sigilo (X) mais os da migração (Y) superam os que restam (Z), há exposição. Aqui Z vai até um prazo oficial. Os prazos oficiais não são uma previsão de quando existirá um computador quântico capaz de quebrar a criptografia de chave pública atual: são as datas em que as autoridades pedem que se tenha deixado de usá-la. A conta é feita no seu navegador: o que você digitar não é enviado nem guardado.'],
  years: ['{0} years', '{0} años', '{0} anos'], year1: ['1 year', '1 año', '1 ano'], months: ['{0} months', '{0} meses', '{0} meses'], month1: ['1 month', '1 mes', '1 mês'],
  spanBoth: ['{0} and {1}', '{0} y {1}', '{0} e {1}'], spanNone: ['less than a month', 'menos de un mes', 'menos de um mês'],
  nist27: ['NIST · 31 Dec 2027 · last day for curves under 384 bits', 'NIST · 31 dic 2027 · último día para las curvas de menos de 384 bits', 'NIST · 31 dez 2027 · último dia para as curvas com menos de 384 bits'],
  nist32: ['NIST · 31 Dec 2032 · planned last day for RSA and all elliptic curves', 'NIST · 31 dic 2032 · último día previsto para RSA y todas las curvas elípticas', 'NIST · 31 dez 2032 · último dia previsto para RSA e todas as curvas elípticas'],
  eu30: ['European Union · 31 Dec 2030 · high-risk use cases migrated', 'Unión Europea · 31 dic 2030 · casos de uso de alto riesgo migrados', 'União Europeia · 31 dez 2030 · casos de uso de alto risco migrados'],
  eu35: ['European Union · 31 Dec 2035 · medium-risk use cases migrated', 'Unión Europea · 31 dic 2035 · casos de uso de riesgo medio migrados', 'União Europeia · 31 dez 2035 · casos de uso de risco médio migrados'],
  uk31: ['United Kingdom · 1 Jan 2031 · highest-priority migrations completed', 'Reino Unido · 1 ene 2031 · migraciones de mayor prioridad completadas', 'Reino Unido · 1 jan 2031 · migrações de maior prioridade concluídas'],
  uk35: ['United Kingdom · 2035 · migration of all systems completed', 'Reino Unido · 2035 · migración de todos los sistemas completada', 'Reino Unido · 2035 · migração de todos os sistemas concluída'],
  ca31: ['Canada · end of 2031 · high-priority federal systems migrated', 'Canadá · fin de 2031 · sistemas federales de alta prioridad migrados', 'Canadá · fim de 2031 · sistemas federais de alta prioridade migrados'],
  ca35: ['Canada · end of 2035 · remaining federal systems migrated', 'Canadá · fin de 2035 · sistemas federales restantes migrados', 'Canadá · fim de 2035 · sistemas federais restantes migrados'],
  ownYear: ['Another year, of your choice (counted to its last day)', 'Otro año, a su elección (contado hasta su último día)', 'Outro ano, à sua escolha (contado até o seu último dia)'],
  report: ['Request a detailed, customized report', 'Solicitar informe detallado y personalizado', 'Solicitar relatório detalhado e personalizado'],
  aboutTitle: ['What this check does', 'Qué hace este chequeo', 'O que esta verificação faz'],
  about1: ['The page sends nothing about you or your site until you press «Check now» or ask for a badge. Then it sends our server the name of the site and the key carried in its address.',
    'La página no envía nada sobre usted ni sobre su sitio hasta que aprieta «Chequear ahora» o pide una insignia. Recién entonces le envía a nuestro servidor el nombre del sitio y la clave que lleva en su dirección.',
    'A página não envia nada sobre você nem sobre o seu site até você apertar «Verificar agora» ou pedir um selo. Só então envia ao nosso servidor o nome do site e a chave que leva no seu endereço.'],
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
  about6: ['When you are done you can delete the TXT record, unless you asked for a badge: it lasts while the record does. There is a limit of checks per hour for each site.', 'Cuando termine puede borrar el registro TXT, salvo que haya pedido una insignia: dura mientras dure el registro. Hay un límite de chequeos por hora para cada sitio.', 'Quando terminar, você pode apagar o registro TXT, a não ser que tenha pedido um selo: ele dura enquanto o registro durar. Há um limite de verificações por hora para cada site.'],
  about7: ['A certificate pasted under «Internal systems» is read in your browser. It is not sent to our server, so nothing about it is recorded.',
    'Un certificado pegado en «Sistemas internos» se lee en su navegador. No se envía a nuestro servidor, así que no se registra nada sobre él.',
    'Um certificado colado em «Sistemas internos» é lido no seu navegador. Não é enviado ao nosso servidor, portanto nada sobre ele é registrado.'],
  about8: ['The examples and the margin calculator run in your browser too: what you choose or type there is not sent.',
    'Los ejemplos y la calculadora de margen también corren en su navegador: lo que elija o escriba allí no se envía.',
    'Os exemplos e a calculadora de margem também rodam no seu navegador: o que você escolher ou digitar ali não é enviado.'],
  about9: ['If you ask for a badge, the server keeps the name of your site, the value of its TXT record and its latest result, and shows that result at the address of the badge. It measures your site again once a day while the record is in your DNS; after three days in a row without the record it deletes all of that. The key is never kept, and no badge enters any figure.',
    'Si pide una insignia, el servidor guarda el nombre de su sitio, el valor de su registro TXT y su último resultado, y muestra ese resultado en la dirección de la insignia. Vuelve a medir su sitio una vez por día mientras el registro esté en su DNS; después de tres días seguidos sin el registro, elimina todo eso. La clave nunca se guarda, y ninguna insignia entra en ninguna cifra.',
    'Se você pedir um selo, o servidor guarda o nome do seu site, o valor do seu registro TXT e o seu último resultado, e mostra esse resultado no endereço do selo. Ele volta a medir o seu site uma vez por dia enquanto o registro estiver no seu DNS; depois de três dias seguidos sem o registro, elimina tudo isso. A chave nunca é guardada, e nenhum selo entra em nenhum número.'],
  embedTitle: ['A badge for your site', 'Una insignia para su sitio', 'Um selo para o seu site'],
  embedLead: ['You can show this result on your own site or repository with a small picture that Q-MONITOR-314 keeps up to date. It names your site, says what its key exchange is and gives the day it was last measured.',
    'Puede mostrar este resultado en su propio sitio o repositorio con una imagen pequeña que Q-MONITOR-314 mantiene al día. Nombra su sitio, dice cómo es su intercambio de claves y da el día en que se midió por última vez.',
    'Você pode mostrar este resultado no seu próprio site ou repositório com uma imagem pequena que o Q-MONITOR-314 mantém atualizada. Ela nomeia o seu site, diz como é a sua troca de chaves e dá o dia em que foi medida pela última vez.'],
  embedKeeps: ['Asking for it changes what is said above: the name of your site and its latest result are kept on our server and shown to anyone at the address of the badge. Your site is measured again once a day, and only while the TXT record stays in your DNS. Delete the record and, after three days in a row without it, the badge and everything kept for it are deleted. If the result changes, the badge changes with it.',
    'Pedirla cambia lo dicho arriba: el nombre de su sitio y su último resultado se guardan en nuestro servidor y se muestran a cualquiera en la dirección de la insignia. Su sitio se vuelve a medir una vez por día, y solo mientras el registro TXT siga en su DNS. Si borra el registro, después de tres días seguidos sin él se eliminan la insignia y todo lo guardado para ella. Si el resultado cambia, la insignia cambia con él.',
    'Pedi-lo muda o que foi dito acima: o nome do seu site e o seu último resultado ficam guardados no nosso servidor e são mostrados a qualquer pessoa no endereço do selo. O seu site volta a ser medido uma vez por dia, e somente enquanto o registro TXT continuar no seu DNS. Se você apagar o registro, depois de três dias seguidos sem ele o selo e tudo o que foi guardado para ele são eliminados. Se o resultado mudar, o selo muda com ele.'],
  embedButton: ['Get the badge', 'Obtener la insignia', 'Obter o selo'],
  embedWorking: ['Looking for the record and measuring again… it can take up to half a minute.', 'Buscando el registro y midiendo de nuevo… puede llevar hasta medio minuto.', 'Procurando o registro e medindo de novo… pode levar até meio minuto.'],
  embedAfter: ['Paste one of the two wherever you want the badge to appear. It updates by itself; keep the TXT record in your DNS for as long as you want it shown.',
    'Pegue una de las dos donde quiera que aparezca la insignia. Se actualiza sola; conserve el registro TXT en su DNS mientras quiera que se muestre.',
    'Cole uma das duas onde quiser que o selo apareça. Ele se atualiza sozinho; mantenha o registro TXT no seu DNS enquanto quiser que seja mostrado.'],
  embedNoRecord: ['The TXT record was not found this time, so no badge was made. Check that it is still in your DNS and try again.',
    'Esta vez no se encontró el registro TXT, así que no se creó la insignia. Verifique que siga en su DNS y pruebe de nuevo.',
    'Desta vez o registro TXT não foi encontrado, então o selo não foi criado. Verifique se ele continua no seu DNS e tente de novo.'],
  embedNotConclusive: ['This time the measurement settled nothing, so no badge was made. Try again later.', 'Esta vez la medición no fue concluyente, así que no se creó la insignia. Pruebe de nuevo más tarde.', 'Desta vez a medição não foi conclusiva, então o selo não foi criado. Tente de novo mais tarde.'],
  embedFull: ['No more badges can be given for now. Write to contact@i-314.com.', 'Por ahora no se pueden dar más insignias. Escriba a contact@i-314.com.', 'Por enquanto não é possível dar mais selos. Escreva para contact@i-314.com.']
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

// >>> certificate
// A certificate read on the visitor's device. Pure functions: no page and no network, so nothing of it can leave the
// browser. The same reading as check.py makes of the certificate a site presents (certificate, status), plus the names.
const CERT_MAX = 100000;
const KEYS = {'1.2.840.113549.1.1.1': 'RSA', '1.2.840.113549.1.1.10': 'RSA', '1.2.840.10045.2.1': 'EC', '1.3.101.112': 'Ed25519', '1.3.101.113': 'Ed448',
  '1.2.840.10040.4.1': 'DSA', '2.16.840.1.101.3.4.3.17': 'ML-DSA-44', '2.16.840.1.101.3.4.3.18': 'ML-DSA-65', '2.16.840.1.101.3.4.3.19': 'ML-DSA-87'};
const CURVES = {'1.2.840.10045.3.1.7': 'P-256', '1.3.132.0.34': 'P-384', '1.3.132.0.35': 'P-521', '1.3.132.0.33': 'P-224'};
function tlv(b, i, end = b.length) {                    // one DER element inside [i, end): its tag and where its content lies
  if (i + 2 > end) throw new RangeError('short');
  const tag = b[i]; let n = b[i + 1]; i += 2;
  if (n & 0x80) {
    const k = n & 0x7f; if (k < 1 || k > 4 || i + k > end) throw new RangeError('length');
    n = 0; for (let j = 0; j < k; j++) n = n * 256 + b[i + j]; i += k;
  }
  if (i + n > end) throw new RangeError('short');
  return [tag, i, i + n];
}
function items(b, start, end) {
  const out = [];
  while (start < end) { const x = tlv(b, start, end); out.push(x); start = x[2]; if (out.length > 2000) throw new RangeError('many'); }
  return out;
}
const inside = (b, x) => items(b, ...tlv(b, x[1], x[2]).slice(1));          // the elements of the one element that x wraps
function oid(b, x) {
  if (x[0] !== 0x06 || x[2] <= x[1]) throw new RangeError('oid');
  const first = Math.min(Math.floor(b[x[1]] / 40), 2), parts = [first, b[x[1]] - 40 * first]; let n = 0;
  for (let i = x[1] + 1; i < x[2]; i++) { n = n * 128 + (b[i] & 0x7f); if (!(b[i] & 0x80)) { parts.push(n); n = 0; } }
  return parts.join('.');
}
function keyStatus(key) {                               // where NIST's transition timelines put a signature key: check.py, status()
  if (key.startsWith('ML-DSA')) return 'pqc';
  if (['ECDSA P-256', 'ECDSA P-224', 'Ed25519'].includes(key)) return 'small';
  if (['ECDSA P-384', 'ECDSA P-521', 'Ed448'].includes(key)) return 'large';
  if (key.startsWith('RSA ')) return Number(key.split(' ')[1]) >= 2048 ? 'large' : 'weak';
  return 'unlisted';
}
function stamp(b, x) {                                  // UTCTime or GeneralizedTime, as an ISO date
  const s = String.fromCharCode(...b.subarray(x[1], Math.min(x[2], x[1] + 20))), full = x[0] === 0x18 ? s : (s.slice(0, 2) < '50' ? '20' : '19') + s;
  if (!/^\d{14}Z$/.test(full) || Number.isNaN(Date.parse(`${full.slice(0, 4)}-${full.slice(4, 6)}-${full.slice(6, 8)}`))) throw new RangeError('time');
  return `${full.slice(0, 4)}-${full.slice(4, 6)}-${full.slice(6, 8)}T${full.slice(8, 10)}:${full.slice(10, 12)}:${full.slice(12, 14)}Z`;
}
// A name is shown as text and never as markup; what could hide or reorder it on screen is dropped all the same.
const named = (b, x) => new TextDecoder().decode(b.subarray(x[1], Math.min(x[2], x[1] + 253))).replace(/[\u0000-\u0020\u007f-\u009f\u200b-\u200f\u2028-\u202e\u2066-\u2069\ufeff\ufffd]/g, '');
function certificate(der) {
  const outer = tlv(der, 0); if (outer[0] !== 0x30 || outer[2] !== der.length) throw new RangeError('shape');
  const top = items(der, outer[1], outer[2]); if (top.length !== 3 || top[0][0] !== 0x30) throw new RangeError('shape');
  const f = items(der, top[0][1], top[0][2]), k = f.length && f[0][0] === 0xa0 ? 1 : 0;          // the version field is optional
  if (f.length < k + 6) throw new RangeError('shape');
  const [issuer, life, holder, spki] = [f[k + 2], items(der, f[k + 3][1], f[k + 3][2]), f[k + 4], items(der, f[k + 5][1], f[k + 5][2])];
  if (life.length !== 2 || spki.length !== 2 || spki[1][0] !== 0x03) throw new RangeError('shape');
  const algorithm = items(der, spki[0][1], spki[0][2]); if (!algorithm.length) throw new RangeError('shape');
  const kind = KEYS[oid(der, algorithm[0])] || 'other'; let key = kind;
  if (kind === 'RSA') {
    const modulus = items(der, ...tlv(der, spki[1][1] + 1, spki[1][2]).slice(1))[0];
    if (!modulus || modulus[0] !== 0x02 || modulus[2] <= modulus[1]) throw new RangeError('shape');
    let a = modulus[1]; while (a < modulus[2] - 1 && der[a] === 0) a++;
    key = `RSA ${(modulus[2] - a - 1) * 8 + 32 - Math.clz32(der[a])}`;
  } else if (kind === 'EC') {
    const known = algorithm.length > 1 && algorithm[1][0] === 0x06 ? CURVES[oid(der, algorithm[1])] : undefined;
    key = known ? `ECDSA ${known}` : 'ECDSA (other)';
  }
  const names = []; let authority = false;
  const extensions = f.slice(k + 6).find(x => x[0] === 0xa3);
  if (extensions) for (const e of inside(der, extensions)) {
    const part = items(der, e[1], e[2]), value = part[part.length - 1]; if (part.length < 2 || value[0] !== 0x04) continue;
    const id = oid(der, part[0]);
    if (id === '2.5.29.17') { for (const g of inside(der, value)) if (g[0] === 0x82 && names.length < 500) names.push(named(der, g)); }
    else if (id === '2.5.29.19') { const basic = inside(der, value); authority = basic.length > 0 && basic[0][0] === 0x01 && der[basic[0][1]] !== 0; }
  }
  if (!names.length) for (const set of items(der, holder[1], holder[2])) for (const pair of items(der, set[1], set[2])) {       // no names listed: the common name
    const part = items(der, pair[1], pair[2]); if (part.length === 2 && oid(der, part[0]) === '2.5.4.3') names.push(named(der, part[1]));
  }
  const same = issuer[2] - issuer[1] === holder[2] - holder[1] && der.subarray(issuer[1], issuer[2]).every((v, i) => v === der[holder[1] + i]);
  return {key, status: keyStatus(key), not_before: stamp(der, life[0]), not_after: stamp(der, life[1]), names: names.filter(Boolean), authority, self_signed: same};
}
// What was pasted: {info, count} for a certificate that could be read, {error} with the text to show otherwise.
// A private key is recognized before anything else, so that the page can empty the field.
function readCertificate(text) {
  if (/-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/.test(text)) return {error: 'certPrivate'};
  if (text.length > 4 * CERT_MAX) return {error: 'certBig'};
  const blocks = [...text.matchAll(/-----BEGIN CERTIFICATE-----([A-Za-z0-9+/=\s]*?)-----END CERTIFICATE-----/g)];
  if (!blocks.length) return {error: 'certNone'};
  try {
    const der = Uint8Array.from(atob(blocks[0][1].replace(/\s+/g, '')), c => c.charCodeAt(0));
    return der.length > CERT_MAX ? {error: 'certBig'} : {info: certificate(der), count: blocks.length};
  } catch { return {error: 'certBroken'}; }
}
// <<< certificate

// >>> margin
// The arithmetic of the margin calculator. Pure: dates and years in, dates and whole months out. It is Mosca's
// inequality (X + Y > Z) with an official date in the place of Z: Y the years a migration takes, X the years the
// information must stay secret. The dates are those of «News & deadlines» in the dashboard; a year given there without
// a day is counted from its first day, the reading that leaves less time.
const DEADLINES = [['nist27', '2027-12-31'], ['nist32', '2032-12-31'], ['eu30', '2030-12-31'], ['eu35', '2035-12-31'], ['uk31', '2031-01-01'], ['uk35', '2035-01-01'], ['ca31', '2031-12-31'], ['ca35', '2035-12-31']];
const addYears = (date, years) => { const d = new Date(date); d.setUTCFullYear(d.getUTCFullYear() + years); return d; };
const wholeMonths = (a, b) => Math.max(0, (b.getUTCFullYear() - a.getUTCFullYear()) * 12 + b.getUTCMonth() - a.getUTCMonth() - (b.getUTCDate() < a.getUTCDate() ? 1 : 0));    // from a to b, b not before a
function margin(today, y, x, deadline) {
  const limit = new Date(`${deadline}T23:59:59Z`), end = addYears(today, y), secret = addYears(end, x), late = end > limit, beyond = secret > limit;
  return {end, secret, limit, late, gap: late ? wholeMonths(limit, end) : wholeMonths(end, limit), start_by: addYears(limit, -y), beyond, over: beyond ? wholeMonths(limit, secret) : 0};
}
const wholeYears = (text, least, most) => /^\d{1,4}$/.test(text.trim()) && Number(text) >= least && Number(text) <= most ? Number(text) : null;
// <<< margin

// What is on screen. `message`, `result` and `cert` are kept as data so that a change of language redraws them.
const state = {domain: null, key: null, record: null, busy: false, message: null, result: null, example: false, embed: null, cert: null, data: undefined, country: '', sector: '', deadline: 'nist32'};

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
  Object.assign(state, {domain, key, record: null, message: null, result: null, example: false, embed: null});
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
  Object.assign(state, {domain: null, key: null, record: null, message: null, result: null, example: false, embed: null});
  writeAddress(); $('domain').value = ''; paint(); $('domain').focus();
}
async function run(forBadge) {
  const embed = forBadge === true;                        // only the badge's own button asks for one: «Check now» passes its click here, not true
  if (state.busy || !state.domain) return;
  Object.assign(state, embed ? {busy: true, embed: {busy: true}} : {busy: true, result: null, example: false, embed: null, message: {key: 'working'}}); paint();
  let body;
  try {
    const answer = await fetch('api/run', {method: 'POST', headers: {'Content-Type': 'application/json'}, body: embed ? JSON.stringify({domain: state.domain, key: state.key, badge: true}) : JSON.stringify({domain: state.domain, key: state.key}), cache: 'no-store', credentials: 'omit', referrerPolicy: 'no-referrer'});
    body = await answer.json();
  } catch { body = {error: 'failed'}; }
  state.busy = false;
  if (embed) {                                            // the result on screen stays; only a measurement that came back replaces it
    if (body.error || !body.key_exchange) state.embed = {error: body.error === 'not_verified' ? 'embedNoRecord' : T[body.error] ? body.error : 'failed'};
    else { state.result = body; published(); state.embed = body.badge && body.badge.path ? {path: body.badge.path} : {error: body.badge && body.badge.error === 'full' ? 'embedFull' : 'embedNotConclusive'}; }
    return paint();
  }
  if (body.error === 'not_verified') { if (body.record) state.record = body.record; state.message = {key: body.dns === 'authoritative' ? 'notYetZone' : 'notYetResolver', bad: true}; }
  else if (body.error || !body.key_exchange) state.message = {key: T[body.error] ? body.error : 'failed', bad: true};
  else { state.message = null; state.result = body; published(); }
  paint();
  if (state.result) $('result').scrollIntoView({behavior: 'smooth', block: 'start'});
}

// One finding: what was looked at, its state and what it means; and, when there is something to do about it, the next step.
function finding(title, kind, mark, badge, value, text, next) {
  const row = E('div', undefined, 'finding'), mood = E('span', undefined, `badge ${kind}`), body = E('div');
  const sign = E('i', mark); sign.setAttribute('aria-hidden', 'true'); mood.append(sign, E('span', badge));
  body.append(mood); if (value) body.append(' ', E('span', `· ${value}`, 'value'));
  row.append(E('h3', title), body, E('p', text));
  if (next) { const p = E('p', undefined, 'next'); p.append(E('b', t('next')), ` ${next}`); row.append(p); }
  return row;
}
const step = key => T[`${key}Next`] ? t(`${key}Next`) : null;           // a state has a next step only when its text exists
const SIGNATURE = {pqc: ['good', '✓', 'sigPqc'], small: ['warn', '!', 'sigSmall'], large: ['warn', '!', 'sigLarge'], weak: ['warn', '!', 'sigWeak']};
const signature = c => c ? SIGNATURE[c.status] || ['none', '?', 'sigUnlisted'] : ['none', '?', 'sigNone'];
function findings(r) {
  const x = r.key_exchange, c = r.certificate, tls = r.tls, out = [], version = tls.version.replace('TLSv', 'TLS ');
  const kex = {hybrid: ['good', '✓', 'kexHybrid'], other_mlkem: ['good', '✓', 'kexOther'], classical: ['warn', '!', 'kexClassic'], no_tls13: ['warn', '!', 'kexOld']}[x.result] || ['none', '?', 'kexNone'];
  out.push(finding(t('kex'), kex[0], kex[1], t(kex[2]), x.group, t(`${kex[2]}Text`, x.group), step(kex[2])));
  const sig = signature(c);
  out.push(finding(t('sig'), sig[0], sig[1], t(sig[2]), c && c.key, t(`${sig[2]}Text`), step(sig[2])));
  out.push(tls.certificate_valid
    ? finding(t('tls'), 'good', '✓', t('tlsValid'), version, t('tlsValidText', version, c ? day(c.not_after) : '–'))
    : finding(t('tls'), 'warn', '!', t('tlsInvalid'), version, t('tlsInvalidText', version, t(T[tls.certificate_error] ? tls.certificate_error : 'not_valid')), step('tlsInvalid')));
  const obs = {pqc: ['good', '✓', 'obsPqc'], no_pqc: ['warn', '!', 'obsNo']}[r.observatory] || ['none', '?', 'obsNone'];
  out.push(finding(t('obs'), obs[0], obs[1], t(obs[2]), '', t(`${obs[2]}Text`)));
  return out;
}

// Examples, made here: no site is contacted, no certificate is read and nothing is sent. They show a site and a system
// that have not started yet, with dates that follow the day they are shown on.
const later = days => new Date(Date.now() + days * 864e5).toISOString();
const exampleResult = () => ({domain: 'www.example.org', address: '192.0.2.10', checked_at: later(0), tls: {version: 'TLSv1.3', certificate_valid: true, certificate_error: null},
  key_exchange: {result: 'classical', group: 'X25519'}, certificate: {key: 'ECDSA P-256', status: 'small', not_after: later(200)}, observatory: 'no_pqc'});
const exampleCertificate = () => ({example: true, count: 1, info: {key: 'RSA 2048', status: 'large', not_before: later(-60), not_after: later(305), names: ['intranet.example.org', 'erp.example.org'], authority: false, self_signed: false}});
function example() {
  if (state.busy) return;
  Object.assign(state, {message: null, result: exampleResult(), example: true}); published(); paint();
  $('result').scrollIntoView({behavior: 'smooth', block: 'start'});
}

// The published aggregates of the dashboard: the same file anybody can download from it. Read once, with the first result.
function published() {
  if (state.data !== undefined || state.loading) return;
  state.loading = true;
  fetch('../qmonitor-tls-aggregates.json', {cache: 'no-cache', credentials: 'omit'}).then(r => r.status === 200 ? r.json() : null).catch(() => null)
    .then(d => { state.data = d && d.infra && d.algorithms && d.country && d.sector ? d : null; if (state.result) compare(); certCompare(); });
}
function quantumSignatures(D) {
  const dist = Object.entries(D.algorithms.signature || {}), total = dist.reduce((n, [, v]) => n + v, 0);
  return total ? t('sigAll', fmt(dist.filter(([k]) => /^ml-?dsa/i.test(k)).reduce((n, [, v]) => n + v, 0)), fmt(total)) : null;
}
function compare() {
  const D = state.data, box = $('compare'); box.replaceChildren();
  if (!D) { if (D === null) box.append(E('p', t('cmpMissing'), 'note')); return; }
  const s = D.infra.shared, o = D.infra.other;
  box.append(E('p', t('cmpInfra', fmt(s.pqc), fmt(s.valid), pct(s.pqc, s.valid), fmt(o.pqc), fmt(o.valid), pct(o.pqc, o.valid))));
  const signatures = quantumSignatures(D); if (signatures) box.append(E('p', signatures));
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

// The certificate of an internal system: read here, by the functions above, and shown. It never goes into a request.
function certShow(found, text) {
  state.cert = found; $('certText').value = text;
  if (found && found.info) published();
  paint();
  if (found && found.info) $('certResult').scrollIntoView({behavior: 'smooth', block: 'nearest'});
}
function certRun() { const text = $('certText').value, found = readCertificate(text); certShow(found, found.error === 'certPrivate' ? '' : text); }
async function certFile(file) {
  if (file.size > 4 * CERT_MAX) return certShow({error: 'certBig'}, '');
  const bytes = new Uint8Array(await file.arrayBuffer()), binary = bytes[0] === 0x30;          // a certificate in DER, not in PEM
  let text = '';
  if (binary) { let raw = ''; for (const b of bytes) raw += String.fromCharCode(b); text = `-----BEGIN CERTIFICATE-----\n${btoa(raw).replace(/(.{64})/g, '$1\n').trim()}\n-----END CERTIFICATE-----`; }
  else text = new TextDecoder().decode(bytes);
  const found = readCertificate(text);
  certShow(found, found.info || (!binary && found.error !== 'certPrivate') ? text : '');        // what is not a certificate is not left on screen
}
function certFindings(i) {
  const now = Date.now(), life = now > Date.parse(i.not_after) ? ['warn', '!', 'lifeOver'] : now < Date.parse(i.not_before) ? ['warn', '!', 'lifeEarly'] : ['good', '✓', 'lifeGood'], sig = signature(i);
  return [finding(t('sig'), sig[0], sig[1], t(sig[2]), i.key, t(`${sig[2]}Text`), step(sig[2])), finding(t('life'), life[0], life[1], t(life[2]), '', t(`${life[2]}Text`, day(i.not_before), day(i.not_after)), step(life[2]))];
}
function certCompare() {
  const D = state.data, box = $('certCompare'); box.replaceChildren();
  const line = D && state.cert && state.cert.info ? quantumSignatures(D) : null;
  if (line) box.append(E('p', line), E('p', t('cmpNote', day(D.cut_utc)), 'note'));
}
function certPaint() {
  const c = state.cert, error = $('certError'), i = c && c.info;
  error.hidden = !(c && c.error); error.textContent = c && c.error ? t(c.error) : '';
  $('certResult').hidden = !i; if (!i) return;
  $('certExampleNote').hidden = !c.example; $('certNote').hidden = Boolean(c.example);
  $('certFor').textContent = t('certFor', i.names.length ? i.names.slice(0, 4).join(', ') + (i.names.length > 4 ? ` ${t('certMore', fmt(i.names.length - 4))}` : '') : t('certNoName'));
  const notes = [c.count > 1 && t('certFirst', fmt(c.count)), i.self_signed ? t('certSelf') : i.authority && t('certCa')].filter(Boolean);
  $('certNotes').replaceChildren(...notes.map(text => E('p', text, 'note')));
  $('certFindings').replaceChildren(...certFindings(i)); certCompare();
}

// The margin calculator. The fields keep what was typed; everything else is drawn again from them.
const inYears = n => n === 1 ? t('year1') : t('years', fmt(n));
function span(months) {
  const y = Math.floor(months / 12), m = months % 12, rest = m === 1 ? t('month1') : t('months', fmt(m));
  return y && m ? t('spanBoth', inYears(y), rest) : y ? inYears(y) : m ? rest : t('spanNone');
}
function planPaint() {
  const pick = $('planZ'), thisYear = new Date().getUTCFullYear();
  if (pick.dataset.lang !== lang) { pick.replaceChildren(...DEADLINES.map(([key]) => new Option(t(key), key)), new Option(t('ownYear'), 'own')); pick.dataset.lang = lang; }       // the choices, once per language
  pick.value = state.deadline;
  const own = state.deadline === 'own'; $('planOwnBox').hidden = !own;
  const texts = [$('planY').value, $('planX').value, $('planOwn').value], y = wholeYears(texts[0], 1, 50), x = wholeYears(texts[1], 0, 100), year = wholeYears(texts[2], thisYear, 2100);
  const bad = (texts[0].trim() && y === null) || (texts[1].trim() && x === null) ? t('planBad') : own && texts[2].trim() && year === null ? t('planBadYear', thisYear) : '';
  const date = own ? year && `${year}-12-31` : (DEADLINES.find(([key]) => key === state.deadline) || [])[1], ready = !bad && y !== null && x !== null && Boolean(date);
  $('planError').hidden = !bad; $('planError').textContent = bad; $('planResult').hidden = !ready; if (!ready) return;
  const now = new Date(), m = margin(now, y, x, date), limit = day(m.limit.toISOString()), ends = day(m.end.toISOString());
  $('planFor').textContent = t('planFor', inYears(y), inYears(x), own ? String(year) : t(state.deadline), day(now.toISOString()));
  const a = m.late ? ['warn', '!', 'planLate'] : ['good', '✓', 'planOk'], b = m.beyond ? ['warn', '!', 'planOut'] : ['good', '✓', 'planIn'];
  $('planFindings').replaceChildren(
    finding(t('planA'), a[0], a[1], t(a[2]), span(m.gap), t(`${a[2]}Text`, inYears(y), ends, limit, span(m.gap), day(m.start_by.toISOString())), step(a[2])),
    finding(t('planB'), b[0], b[1], t(b[2]), m.beyond ? span(m.over) : '', t(`${b[2]}Text`, day(m.secret.toISOString()), limit, span(m.over)), step(b[2])));
}

// Printing, or saving as PDF from the print dialog of the browser. A button sends only its own result to paper. Browsers
// print the address of the page, and that address carries the key of a check: it is taken off while the page is printed.
let toPrint = null;
const bare = () => { try { history.replaceState(null, '', location.pathname + location.search); } catch { /* refused on some pages */ } };
function paper(which) { toPrint = which; bare(); setTimeout(() => window.print(), 80); }       // the address first, so that the browser prints the bare one
addEventListener('beforeprint', () => { document.body.dataset.print = toPrint || 'all'; $('printLine').textContent = t('printLine', day(later(0), true)); bare(); });
const printed = () => { toPrint = null; delete document.body.dataset.print; writeAddress(); };
addEventListener('afterprint', printed); matchMedia('print').addEventListener('change', e => { if (!e.matches) printed(); });       // either signal, whichever the browser gives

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
  if (r) {
    $('exampleNote').hidden = !state.example; $('measured').hidden = $('quick').hidden = state.example;
    $('measured').textContent = t('measured', r.domain, r.address, day(r.checked_at, true)); $('findings').replaceChildren(...findings(r)); compare();
  }
  // The badge: offered for a real result that settles something, made only when its button is pressed.
  const em = state.embed, can = Boolean(r) && !state.example && ['pqc', 'no_pqc'].includes(r.observatory), made = Boolean(can && em && em.path);
  $('embed').hidden = !can; $('embedAsk').hidden = made; $('embedAsk').disabled = state.busy; $('embedMade').hidden = !made;
  $('embedStatus').hidden = !em || made; $('embedStatus').textContent = em && em.busy ? t('embedWorking') : em && em.error ? t(em.error) : ''; $('embedStatus').className = em && em.error ? 'msg bad' : 'msg';
  if (made) {
    const src = new URL(em.path, location.href).href, home = new URL('./', location.href).href, alt = `${r.domain}: key exchange checked daily by Q-MONITOR-314`;
    if ($('embedShow').dataset.of !== src) { const img = E('img'); img.alt = alt; img.height = 20; img.src = src; $('embedShow').replaceChildren(img); $('embedShow').dataset.of = src; }
    $('embedMd').textContent = `[![${alt}](${src})](${home})`; $('embedHtml').textContent = `<a href="${home}"><img src="${src}" alt="${alt}" height="20"></a>`;
  }
  certPaint(); planPaint();
}

for (const b of document.querySelectorAll('.langs button')) b.addEventListener('click', () => { if (LANGS.includes(b.dataset.lang)) { lang = b.dataset.lang; writeAddress(); paint(); } });
for (const b of document.querySelectorAll('button.copy')) b.addEventListener('click', async () => {
  try { await navigator.clipboard.writeText($(b.dataset.copy).textContent); b.textContent = t('copied'); setTimeout(() => { b.textContent = t('copy'); }, 1600); }
  catch { getSelection().selectAllChildren($(b.dataset.copy)); }
});
$('start').addEventListener('click', start); $('run').addEventListener('click', run); $('reset').addEventListener('click', reset); $('embedAsk').addEventListener('click', () => run(true));
$('certRun').addEventListener('click', certRun); $('certClear').addEventListener('click', () => { certShow(null, ''); $('certText').focus(); });
$('certFile').addEventListener('change', e => { const file = e.target.files[0]; e.target.value = ''; if (file) certFile(file); });
$('example').addEventListener('click', example); $('certExample').addEventListener('click', () => certShow(exampleCertificate(), ''));
for (const id of ['planY', 'planX', 'planOwn']) $(id).addEventListener('input', planPaint);
$('planZ').addEventListener('change', e => { state.deadline = e.target.value; planPaint(); });
for (const b of document.querySelectorAll('button[data-print]')) b.addEventListener('click', () => paper(b.dataset.print));
$('domain').addEventListener('keydown', e => { if (e.key === 'Enter') { e.preventDefault(); if (!e.repeat) start(); } });
addEventListener('hashchange', () => { const a = readAddress(); if (a && (a.domain !== state.domain || a.key !== state.key)) { $('domain').value = a.domain; open(a.domain, a.key); } });
paint();
const first = readAddress(); if (first) { $('domain').value = first.domain; open(first.domain, first.key); }
