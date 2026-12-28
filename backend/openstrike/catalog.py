"""Textos fixos de cada checagem: por que importa e como corrigir.

A evidência e a severidade vêm do scanner. O texto daqui é copiado para cada ocorrência, então editar o
catálogo não altera relatórios antigos.
"""

from dataclasses import dataclass


@dataclass(frozen=True)
class Fix:
    label: str
    code: str


@dataclass(frozen=True)
class Reference:
    label: str
    url: str


def cwe(number: int) -> Reference:
    """O tipo de fraqueza. Problemas de configuração não têm CVE, que identifica uma falha de um programa."""
    return Reference(f"CWE-{number}", f"https://cwe.mitre.org/data/definitions/{number}.html")


@dataclass(frozen=True)
class Check:
    category: str
    title: str
    why: str
    recommendation: str
    fixes: tuple[Fix, ...] = ()
    references: tuple[Reference, ...] = ()


def _header(name: str, value: str) -> tuple[Fix, ...]:
    return (
        Fix("Apache", f'# Requer: a2enmod headers\nHeader always set {name} "{value}"'),
        Fix("Nginx", f'add_header {name} "{value}" always;'),
    )


_CSP = "default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'self'"

_TLS_FIX = (
    Fix(
        "Apache",
        "# /etc/apache2/mods-available/ssl.conf\n"
        "SSLProtocol -all +TLSv1.2 +TLSv1.3\n"
        "SSLCipherSuite ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:"
        "ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:"
        "ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305\n"
        "SSLHonorCipherOrder off\n"
        "SSLCompression off",
    ),
    Fix(
        "Nginx",
        "ssl_protocols TLSv1.2 TLSv1.3;\n"
        "ssl_ciphers ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:"
        "ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:"
        "ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305;\n"
        "ssl_prefer_server_ciphers off;",
    ),
)
_UPDATE_OPENSSL = (
    Fix(
        "Debian e Ubuntu",
        "sudo apt update\nsudo apt install --only-upgrade openssl 'libssl*'\nsudo systemctl restart apache2",
    ),
)

_FIREWALL = (
    Fix(
        "Firewall (ufw)",
        "# Troque PORTA e IP_AUTORIZADO. A ordem importa: a liberação vem antes do bloqueio.\n"
        "sudo ufw allow from IP_AUTORIZADO to any port PORTA proto tcp\n"
        "sudo ufw deny PORTA/tcp\n"
        "# Portas publicadas pelo Docker ignoram o ufw. Nesse caso, publique em 127.0.0.1.",
    ),
)

CATALOG: dict[str, Check] = {
    # --- Web e HTTP ---
    "http.https_missing": Check(
        "http",
        "O site não usa HTTPS",
        "Sem HTTPS, quem estiver na mesma rede consegue ler e alterar tudo o que passa entre o usuário e o "
        "site, inclusive senhas.",
        "Instale um certificado e publique o site em HTTPS. Em sites públicos, o Let's Encrypt é gratuito e "
        "renova sozinho. Na rede interna, use a CA da empresa.",
        (
            Fix(
                "Apache com Let's Encrypt",
                "sudo apt install certbot python3-certbot-apache\nsudo certbot --apache -d SEU_DOMINIO",
            ),
        ),
        references=(cwe(319),),
    ),
    "http.redirect_missing": Check(
        "http",
        "O acesso por HTTP não é levado para HTTPS",
        "Quem digita o endereço sem https:// continua em uma conexão aberta, mesmo que o site tenha HTTPS.",
        "Redirecione todo o tráfego da porta HTTP para HTTPS com um redirecionamento permanente.",
        (
            Fix(
                "Apache",
                "<VirtualHost *:80>\n    ServerName SEU_DOMINIO\n"
                "    Redirect permanent / https://SEU_DOMINIO/\n</VirtualHost>",
            ),
            Fix(
                "Nginx",
                "server {\n    listen 80;\n    server_name SEU_DOMINIO;\n    return 301 https://$host$request_uri;\n}",
            ),
        ),
        references=(cwe(319),),
    ),
    "http.hsts": Check(
        "http",
        "HSTS ausente ou fraco",
        "O HSTS faz o navegador usar sempre HTTPS neste site. Sem ele, o primeiro acesso ainda pode ser "
        "interceptado e desviado para uma versão sem proteção.",
        "Comece com um prazo curto, como 300 segundos. Depois de confirmar que tudo funciona em HTTPS, suba "
        "para um ano. Só acrescente includeSubDomains se todos os subdomínios já usarem HTTPS.",
        _header("Strict-Transport-Security", "max-age=31536000"),
        references=(cwe(319),),
    ),
    "http.csp_missing": Check(
        "http",
        "Sem política de segurança de conteúdo (CSP)",
        "A CSP limita de onde a página pode carregar scripts. Ela reduz muito o estrago se alguém conseguir "
        "injetar código no site.",
        "Publique primeiro em modo de teste, com Content-Security-Policy-Report-Only, e veja no console do "
        "navegador o que seria bloqueado. Ajuste as origens e só então ative.",
        _header("Content-Security-Policy", _CSP),
        references=(cwe(693),),
    ),
    "http.csp_weak": Check(
        "http",
        "A política de segurança de conteúdo (CSP) é permissiva",
        "A política existe, mas aceita scripts que um invasor conseguiria injetar. Assim ela protege pouco.",
        "Troque 'unsafe-inline' por nonces ou hashes, remova 'unsafe-eval' e liste só as origens de que o "
        "site precisa, sem curingas.",
        (
            Fix(
                "Exemplo de política",
                f"Content-Security-Policy: {_CSP}; script-src 'self' 'nonce-VALOR_ALEATORIO'",
            ),
        ),
        references=(cwe(693),),
    ),
    "http.content_type_options": Check(
        "http",
        "O navegador pode adivinhar o tipo dos arquivos",
        "Sem X-Content-Type-Options, um arquivo enviado por um usuário pode ser interpretado como script.",
        "Envie o cabeçalho X-Content-Type-Options com o valor nosniff em todas as respostas.",
        _header("X-Content-Type-Options", "nosniff"),
        references=(cwe(693),),
    ),
    "http.clickjacking": Check(
        "http",
        "O site pode ser aberto dentro de outra página",
        "Um site malicioso pode carregar o seu em uma moldura invisível e induzir cliques em botões reais.",
        "Defina frame-ancestors na CSP. O X-Frame-Options cobre navegadores antigos. Se outro sistema seu "
        "precisa incorporar esta página, inclua a origem dele em frame-ancestors.",
        _header("X-Frame-Options", "SAMEORIGIN"),
        references=(cwe(1021),),
    ),
    "http.referrer_policy": Check(
        "http",
        "Sem política de Referrer",
        "Ao sair do site, o navegador pode informar o endereço de origem a terceiros. Navegadores atuais já "
        "limitam isso, mas o cabeçalho garante o mesmo comportamento em todos.",
        "Defina Referrer-Policy como strict-origin-when-cross-origin, ou no-referrer em sistemas internos.",
        _header("Referrer-Policy", "strict-origin-when-cross-origin"),
    ),
    "http.permissions_policy": Check(
        "http",
        "Sem restrição de recursos do navegador",
        "O Permissions-Policy desliga recursos como câmera, microfone e localização, que um script injetado "
        "poderia tentar usar.",
        "Desligue os recursos que o site não usa.",
        _header("Permissions-Policy", "camera=(), microphone=(), geolocation=()"),
    ),
    "http.version_disclosure": Check(
        "http",
        "O servidor informa a versão do software",
        "A versão exata ajuda um invasor a escolher falhas conhecidas para tentar.",
        "Oculte a versão nos cabeçalhos. Isso não substitui manter o software atualizado.",
        (
            Fix(
                "Apache",
                "# /etc/apache2/conf-available/security.conf\nServerTokens Prod\nServerSignature Off\n"
                "Header always unset X-Powered-By",
            ),
            Fix("PHP (php.ini)", "expose_php = Off"),
            Fix("Nginx", "server_tokens off;"),
        ),
        references=(cwe(497),),
    ),
    "http.cookie_flags": Check(
        "http",
        "Cookie sem todas as proteções",
        "Secure impede o envio sem criptografia, HttpOnly impede que scripts leiam o cookie e SameSite reduz "
        "ações forjadas por outros sites. Em cookies de sessão, a falta delas facilita o roubo do acesso.",
        "Ajuste na própria aplicação, onde o cookie é criado. Não use HttpOnly em cookies que o JavaScript "
        "do site precisa ler, como alguns tokens CSRF.",
        (
            Fix(
                "PHP (php.ini)",
                "session.cookie_secure = 1\nsession.cookie_httponly = 1\nsession.cookie_samesite = Lax",
            ),
            Fix("Resposta HTTP esperada", "Set-Cookie: NOME=VALOR; Path=/; Secure; HttpOnly; SameSite=Lax"),
        ),
    ),
    "http.cors_permissive": Check(
        "http",
        "Outros sites podem ler as respostas (CORS)",
        "Com CORS permissivo, uma página de outro domínio consegue ler dados deste site pelo navegador do usuário.",
        "Responda com Access-Control-Allow-Origin só para origens de uma lista fixa. Nunca copie a origem "
        "recebida, principalmente junto com Access-Control-Allow-Credentials.",
        (
            Fix(
                "Apache",
                'SetEnvIf Origin "^https://app\\.exemplo\\.com$" CORS_OK=$0\n'
                "Header always set Access-Control-Allow-Origin %{CORS_OK}e env=CORS_OK\n"
                "Header always merge Vary Origin",
            ),
        ),
        references=(cwe(942),),
    ),
    "http.trace_enabled": Check(
        "http",
        "O método TRACE está ativo",
        "O TRACE devolve a requisição inteira, com cookies e credenciais. Ele só serve para diagnóstico.",
        "Desative o método no servidor web.",
        (Fix("Apache", "# /etc/apache2/conf-available/security.conf\nTraceEnable Off"),),
    ),
    "http.risky_methods": Check(
        "http",
        "O servidor anuncia métodos que alteram dados",
        "PUT, DELETE e PATCH são normais em APIs, mas em um site comum podem permitir alterar arquivos. O "
        "OpenStrike só leu a lista anunciada e não tentou usar os métodos.",
        "Confirme se a aplicação precisa destes métodos e se eles exigem autenticação. Se não precisar, "
        "bloqueie no servidor.",
        (
            Fix(
                "Apache",
                '<Location "/">\n    AllowMethods GET POST HEAD OPTIONS\n</Location>\n# Requer: a2enmod allowmethods',
            ),
        ),
    ),
    "http.exposed_file": Check(
        "http",
        "Arquivo sensível acessível pela internet ou rede",
        "Arquivos como .env, .git e backups costumam conter senhas, chaves e código-fonte. Quem baixa um "
        "deles pode entrar em outros sistemas.",
        "Remova o arquivo da pasta pública e bloqueie o acesso no servidor. Se havia senhas ou chaves, "
        "troque todas: considere que já foram copiadas.",
        (
            Fix(
                "Apache",
                "# Bloqueia arquivos e pastas ocultos, exceto .well-known\n"
                '<LocationMatch "(^|/)\\.(?!well-known(/|$))">\n    Require all denied\n</LocationMatch>\n'
                '<FilesMatch "\\.(sql|bak|old|zip|tar|gz|tgz)$">\n    Require all denied\n</FilesMatch>',
            ),
            Fix(
                "Nginx",
                "location ~ /\\.(?!well-known/) { deny all; }\n"
                "location ~* \\.(sql|bak|old|zip|tar|gz|tgz)$ { deny all; }",
            ),
        ),
        references=(cwe(538),),
    ),
    "http.directory_listing": Check(
        "http",
        "A listagem de diretórios está ativa",
        "Qualquer pessoa pode navegar pelas pastas e encontrar arquivos que não deveriam ser públicos.",
        "Desative a listagem automática. Se a pasta é um repositório de arquivos público de propósito, marque "
        "como risco aceito.",
        (
            Fix("Apache", '<Directory "/var/www/html">\n    Options -Indexes\n</Directory>'),
            Fix("Nginx", "autoindex off;"),
        ),
        references=(cwe(548),),
    ),
    # --- TLS ---
    "tls.legacy_protocol": Check(
        "tls",
        "Protocolo TLS antigo ativo",
        "Versões antigas têm falhas conhecidas e já foram abandonadas pelos navegadores.",
        "Aceite somente TLS 1.2 e 1.3. Antes, confirme se nenhum equipamento antigo da rede depende da versão "
        "que será desligada.",
        _TLS_FIX,
        references=(cwe(327),),
    ),
    "tls.modern_missing": Check(
        "tls",
        "TLS 1.3 não disponível",
        "O TLS 1.3 é mais rápido e elimina opções inseguras. O TLS 1.2 bem configurado ainda é seguro.",
        "Ative o TLS 1.3. É preciso OpenSSL 1.1.1 ou mais novo.",
        _TLS_FIX,
    ),
    "tls.weak_cipher": Check(
        "tls",
        "Cifras fracas aceitas",
        "Com estas cifras, a proteção pode ser quebrada ou simplesmente não existir, mesmo com o cadeado no navegador.",
        "Use apenas cifras modernas, com AES-GCM ou ChaCha20.",
        _TLS_FIX,
        references=(cwe(327),),
    ),
    "tls.forward_secrecy": Check(
        "tls",
        "Conexões sem sigilo futuro",
        "Sem sigilo futuro, quem gravar o tráfego hoje e obtiver a chave do servidor depois consegue ler tudo.",
        "Ofereça cifras com ECDHE.",
        _TLS_FIX,
    ),
    "tls.cert_expired": Check(
        "tls",
        "Certificado fora da validade",
        "Os navegadores mostram um alerta e bloqueiam o acesso. Integrações entre sistemas também param.",
        "Emita um novo certificado agora e automatize a renovação.",
        (
            Fix(
                "Let's Encrypt",
                "sudo certbot renew\nsudo systemctl reload apache2\nsystemctl list-timers certbot",
            ),
        ),
    ),
    "tls.cert_expiring": Check(
        "tls",
        "Certificado perto de vencer",
        "Quando vencer, os usuários verão um alerta de segurança e integrações vão parar.",
        "Renove o certificado e confirme se a renovação automática está funcionando.",
        (Fix("Let's Encrypt", "sudo certbot renew --dry-run\nsystemctl list-timers certbot"),),
    ),
    "tls.cert_hostname": Check(
        "tls",
        "O certificado não vale para este endereço",
        "O navegador não consegue confirmar que está falando com o servidor certo e mostra um alerta.",
        "Emita um certificado que inclua este endereço na lista de nomes (SAN). Verifique também se o servidor "
        "não está entregando o certificado de outro site.",
    ),
    "tls.cert_untrusted": Check(
        "tls",
        "A cadeia do certificado não é confiável",
        "O certificado é autoassinado, vem de uma CA desconhecida ou faltam certificados intermediários. Os "
        "usuários se acostumam a ignorar alertas, o que facilita ataques.",
        "Em sites públicos, use uma CA reconhecida e envie a cadeia completa. Na rede interna, use a CA da "
        "empresa e informe o arquivo dela ao OpenStrike em OPENSTRIKE_EXTRA_CA_FILE.",
        (
            Fix(
                "Apache",
                "# O arquivo deve conter o certificado do site e os intermediários\n"
                "SSLCertificateFile /etc/letsencrypt/live/SEU_DOMINIO/fullchain.pem\n"
                "SSLCertificateKeyFile /etc/letsencrypt/live/SEU_DOMINIO/privkey.pem",
            ),
        ),
    ),
    "tls.cert_weak": Check(
        "tls",
        "O certificado usa criptografia fraca",
        "Chaves curtas e assinaturas antigas podem ser quebradas, permitindo que alguém se passe pelo site.",
        "Emita outro certificado com chave RSA de 2048 bits ou mais, ou ECDSA P-256, assinado com SHA-256.",
        references=(cwe(327),),
    ),
    "tls.heartbleed": Check(
        "tls",
        "Vulnerável ao Heartbleed (CVE-2014-0160)",
        "Qualquer pessoa pode ler trechos da memória do servidor, inclusive senhas e a chave privada.",
        "Atualize o OpenSSL agora, reinicie os serviços, emita um certificado com chave nova, revogue o antigo "
        "e troque as senhas que passaram por este servidor.",
        _UPDATE_OPENSSL,
    ),
    "tls.ccs_injection": Check(
        "tls",
        "Vulnerável à injeção de CCS (CVE-2014-0224)",
        "Alguém no meio do caminho pode decifrar e alterar a conexão.",
        "Atualize o OpenSSL e reinicie os serviços.",
        _UPDATE_OPENSSL,
    ),
    "tls.robot": Check(
        "tls",
        "Vulnerável ao ataque ROBOT",
        "Um invasor pode decifrar conexões gravadas que usaram troca de chaves RSA.",
        "Desative as cifras com troca de chaves RSA e atualize o software do servidor ou do balanceador.",
        _TLS_FIX,
        references=(
            cwe(203),
            Reference("Aviso do ROBOT", "https://robotattack.org/"),
        ),
    ),
    "tls.compression": Check(
        "tls",
        "Compressão TLS ativa (CRIME)",
        "A compressão permite deduzir cookies de sessão observando o tamanho das mensagens.",
        "Desative a compressão TLS.",
        _TLS_FIX,
    ),
    "tls.renegotiation": Check(
        "tls",
        "Renegociação TLS insegura",
        "Um invasor pode inserir dados no início da conexão de outra pessoa.",
        "Atualize a biblioteca TLS do servidor para uma versão com renegociação segura (RFC 5746).",
        _UPDATE_OPENSSL,
    ),
    # --- Portas ---
    "ports.database": Check(
        "ports",
        "Banco de dados aberto na rede",
        "Bancos de dados são feitos para conversar só com a aplicação. Abertos, ficam sujeitos a tentativas de senha, "
        "a falhas do próprio serviço e, se estiverem sem senha, à cópia ou perda dos dados.",
        "Deixe o serviço escutar só no próprio servidor. Se outra máquina precisa acessar, libere apenas o IP dela no "
        "firewall ou use uma VPN. Confirme também se o acesso exige senha.",
        (
            Fix("MySQL ou MariaDB", "# /etc/mysql/mariadb.conf.d/50-server.cnf\nbind-address = 127.0.0.1"),
            Fix("PostgreSQL", "# postgresql.conf\nlisten_addresses = 'localhost'"),
            Fix("Redis", "# /etc/redis/redis.conf\nbind 127.0.0.1 -::1\nprotected-mode yes"),
            *_FIREWALL,
        ),
    ),
    "ports.remote_access": Check(
        "ports",
        "Acesso remoto aberto na rede",
        "Serviços que dão controle da máquina são os mais procurados por invasores, que testam senhas vazadas o dia "
        "todo. RDP exposto é uma porta de entrada comum de ransomware.",
        "Publique o acesso remoto só por VPN ou libere no firewall apenas os IPs da equipe. Antes de fechar, confirme "
        "que você tem outro caminho para entrar no servidor.",
        _FIREWALL,
    ),
    "ports.file_sharing": Check(
        "ports",
        "Compartilhamento de arquivos ou RPC aberto na rede",
        "SMB, NFS e RPC foram feitos para redes locais. Abertos, podem expor arquivos e já foram o caminho de ataques "
        "em massa, como o WannaCry.",
        "Bloqueie estas portas na borda da rede e libere só para as máquinas que usam o compartilhamento.",
        _FIREWALL,
    ),
    "ports.cleartext": Check(
        "ports",
        "Serviço antigo sem criptografia",
        "Telnet, FTP e rsh costumam enviar usuário e senha em texto aberto. Quem estiver no caminho consegue ler.",
        "Troque Telnet e rsh por SSH, e FTP por SFTP ou FTPS. Depois desligue o serviço antigo. Se um equipamento só "
        "aceita Telnet, restrinja o acesso à rede de gerência. Em FTP, confira se o servidor já exige TLS.",
        (Fix("Ver o que usa a porta (Linux)", "sudo ss -ltnp 'sport = :PORTA'"), *_FIREWALL),
        references=(cwe(319),),
    ),
    "ports.admin": Check(
        "ports",
        "Painel ou serviço interno aberto na rede",
        "Painéis e serviços de infraestrutura dão poder sobre o servidor inteiro. Uma senha fraca ou uma falha sem "
        "correção basta para perder o controle dele. A API do Docker sem TLS dá acesso de root a quem se conectar.",
        "Deixe estes serviços só na rede de gerência ou atrás de VPN, com login em duas etapas quando houver.",
        _FIREWALL,
    ),
    "ports.unexpected": Check(
        "ports",
        "Porta aberta fora do esperado",
        "Uma porta que ninguém esperava pode ser um serviço instalado por engano, uma regra de firewall larga demais "
        "ou sinal de invasão.",
        "Descubra qual programa abriu a porta. Se não for necessário, desligue. Se for normal, inclua a porta na lista "
        "de portas esperadas deste alvo.",
        (Fix("Ver o que usa a porta (Linux)", "sudo ss -ltnp 'sport = :PORTA'"), *_FIREWALL),
    ),
    "ports.not_reviewed": Check(
        "ports",
        "Portas abertas para conferir",
        "Cada porta aberta é um serviço que precisa ser mantido e protegido. As que ninguém usa só aumentam o risco.",
        "Confira se cada porta precisa mesmo existir e desligue as que não são usadas. Depois, registre as normais "
        "como portas esperadas deste alvo, para as próximas verificações destacarem só o que mudou.",
    ),
    # --- CVE ---
    "software.known_cves": Check(
        "software",
        "Versão com possíveis falhas conhecidas",
        "Falhas publicadas têm detalhes abertos, e invasores procuram servidores com as versões afetadas. As marcadas "
        "como exploradas já foram usadas em ataques reais.",
        "Confira no servidor a versão instalada e se as correções de segurança já foram aplicadas. Se não foram, "
        "atualize o programa pelo mesmo meio em que ele foi instalado, depois de fazer backup e testar.",
        (
            Fix(
                "Debian e Ubuntu",
                "# Mostra a versão do pacote e o que falta atualizar\n"
                "dpkg -l | grep -Ei 'apache2|nginx|openssh|openssl|php'\n"
                "sudo apt update && apt list --upgradable",
            ),
            Fix("Red Hat, Rocky e Alma", "sudo dnf updateinfo list --security"),
        ),
        references=(cwe(1395),),
    ),
}
