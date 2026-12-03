// PQC.LIST — Copy-Pasteable Post-Quantum Configuration Generators
// Covers Web Servers, Cloud Providers, SSH/VPN/Mail, and Languages/Runtimes.

window.PQC_DATA = window.PQC_DATA || {};

window.PQC_DATA.CATEGORIES = [
  { id: 'all', label: 'All Targets', short: 'All' },
  { id: 'web', label: 'Web Servers & Proxies', short: 'Web & Proxies' },
  { id: 'cloud', label: 'Cloud Providers & Edge', short: 'Cloud & Edge' },
  { id: 'infra', label: 'SSH, VPN & Mail', short: 'SSH, VPN & Mail' },
  { id: 'lang', label: 'Frameworks & Runtimes', short: 'Languages & SDKs' }
];

window.PQC_DATA.CONFIGS = [
  // =========================================================================
  // 1. WEB SERVERS & REVERSE PROXIES
  // =========================================================================
  {
    id: 'nginx',
    name: 'NGINX',
    category: 'web',
    lang: 'nginx',
    filename: 'nginx-pqc-tls.conf',
    minVersion: 'NGINX 1.27+ · OpenSSL 3.5+',
    supportLevel: 'native',
    supportLabel: 'Native OpenSSL 3.5+',
    tags: ['nginx', 'tls 1.3', 'X25519MLKEM768', 'reverse proxy', 'http', 'openssl'],
    summary:
      'Enables hybrid ML-KEM key exchange via OpenSSL 3.5+ using ssl_ecdh_curve with strict TLS 1.3 framing and optional HSTS.',
    gotcha:
      'Verify your NGINX binary links against OpenSSL 3.5+ (`nginx -V 2>&1 | grep OpenSSL`). Older builds silently reject X25519MLKEM768 at reload.',
    verify: (ctx) =>
      `openssl s_client -connect ${ctx.domain}:443 -servername ${ctx.domain} -tls1_3 -groups ${
        ctx.profile === 'cnsa2' ? 'SecP384r1MLKEM1024' : 'X25519MLKEM768'
      } -brief`,
    render: (ctx) => {
      const hsts = ctx.hsts
        ? `    add_header Strict-Transport-Security "max-age=63072000; includeSubDomains; preload" always;\n`
        : '';

      if (ctx.profile === 'cnsa2') {
        return `# /etc/nginx/conf.d/${ctx.domain}.conf — CNSA 2.0 Strict Profile
# Requires: NGINX linked against OpenSSL 3.5+
server {
    listen 443 ssl;
    listen [::]:443 ssl;
    http2 on;
    server_name ${ctx.domain};

    ssl_certificate     /etc/ssl/certs/${ctx.domain}-fullchain.pem;
    ssl_certificate_key /etc/ssl/private/${ctx.domain}-privkey.pem;

    # CNSA 2.0: TLS 1.3 exclusively (AES-256-GCM + SHA-384)
    ssl_protocols TLSv1.3;
    ssl_conf_command Ciphersuites TLS_AES_256_GCM_SHA384;

    # CNSA 2.0 Level 5 hybrid & pure ML-KEM-1024 preference
    ssl_ecdh_curve SecP384r1MLKEM1024:MLKEM1024;
    ssl_prefer_server_ciphers on;

    ssl_session_timeout 10m;
    ssl_session_cache shared:PQSSL:10m;
    ssl_session_tickets off;

${hsts}    add_header X-Content-Type-Options "nosniff" always;
    add_header X-Frame-Options "DENY" always;

    location / {
        proxy_pass http://127.0.0.1:8080;
    }
}`;
      }

      if (ctx.profile === 'compat') {
        return `# /etc/nginx/conf.d/${ctx.domain}.conf — Transitional (PQ + Hardened TLS 1.2)
# Requires: NGINX linked against OpenSSL 3.5+
server {
    listen 443 ssl;
    listen [::]:443 ssl;
    http2 on;
    server_name ${ctx.domain};

    ssl_certificate     /etc/ssl/certs/${ctx.domain}-fullchain.pem;
    ssl_certificate_key /etc/ssl/private/${ctx.domain}-privkey.pem;

    # Prefer TLS 1.3 hybrid PQ; keep hardened AEAD-only TLS 1.2 for legacy clients
    ssl_protocols TLSv1.3 TLSv1.2;
    ssl_ciphers ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:ECDHE-ECDSA-AES128-GCM-SHA256;
    ssl_prefer_server_ciphers off;

    # Hybrid ML-KEM first for TLS 1.3 peers, classical ECDHE fallback
    ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1:secp384r1;

    ssl_session_timeout 1d;
    ssl_session_cache shared:PQSSL:10m;
    ssl_session_tickets off;

${hsts}    add_header X-Content-Type-Options "nosniff" always;

    location / {
        proxy_pass http://127.0.0.1:8080;
    }
}`;
      }

      return `# /etc/nginx/conf.d/${ctx.domain}.conf — Hybrid Modern Profile (Recommended)
# Requires: NGINX linked against OpenSSL 3.5+
server {
    listen 443 ssl;
    listen [::]:443 ssl;
    http2 on;
    server_name ${ctx.domain};

    ssl_certificate     /etc/ssl/certs/${ctx.domain}-fullchain.pem;
    ssl_certificate_key /etc/ssl/private/${ctx.domain}-privkey.pem;

    # Post-quantum key exchange requires TLS 1.3
    ssl_protocols TLSv1.3;
    ssl_conf_command Ciphersuites TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256;

    # Prefer hybrid ML-KEM-768 + X25519, graceful classical fallback
    ssl_ecdh_curve X25519MLKEM768:SecP256r1MLKEM768:X25519:prime256v1;
    ssl_prefer_server_ciphers off;

    ssl_session_timeout 1d;
    ssl_session_cache shared:PQSSL:10m;
    ssl_session_tickets off;

${hsts}    add_header X-Content-Type-Options "nosniff" always;

    location / {
        proxy_pass http://127.0.0.1:8080;
    }
}`;
    }
  },

  {
    id: 'apache',
    name: 'Apache HTTP Server (mod_ssl)',
    category: 'web',
    lang: 'apache',
    filename: 'apache-pqc-ssl.conf',
    minVersion: 'Apache 2.4.62+ · OpenSSL 3.5+',
    supportLevel: 'native',
    supportLabel: 'Native OpenSSL 3.5+',
    tags: ['apache', 'httpd', 'mod_ssl', 'X25519MLKEM768', 'tls 1.3'],
    summary:
      'Configures mod_ssl key exchange groups via SSLOpenSSLConfCmd Curves with TLS 1.3 hybrid post-quantum negotiation.',
    gotcha:
      'Ensure mod_headers is enabled if using HSTS (`a2enmod ssl headers http2`). Check linked OpenSSL via `httpd -V` or `ldd $(which apache2)`.',
    verify: (ctx) =>
      `openssl s_client -connect ${ctx.domain}:443 -servername ${ctx.domain} -tls1_3 -groups ${
        ctx.profile === 'cnsa2' ? 'SecP384r1MLKEM1024' : 'X25519MLKEM768'
      } -brief`,
    render: (ctx) => {
      const hsts = ctx.hsts
        ? `    Header always set Strict-Transport-Security "max-age=63072000; includeSubDomains; preload"\n`
        : '';

      if (ctx.profile === 'cnsa2') {
        return `# /etc/apache2/sites-available/${ctx.domain}-ssl.conf — CNSA 2.0 Strict
<VirtualHost *:443>
    ServerName ${ctx.domain}
    Protocols h2 http/1.1

    SSLEngine on
    SSLCertificateFile      /etc/ssl/certs/${ctx.domain}-fullchain.pem
    SSLCertificateKeyFile   /etc/ssl/private/${ctx.domain}-privkey.pem

    # CNSA 2.0: TLS 1.3 only + AES-256-GCM-SHA384
    SSLProtocol             -all +TLSv1.3
    SSLCipherSuite          TLSv1.3 TLS_AES_256_GCM_SHA384
    SSLHonorCipherOrder     on
    SSLSessionTickets       off

    # Enforce Level 5 ML-KEM-1024 hybrid/pure groups via OpenSSL 3.5+
    SSLOpenSSLConfCmd       Curves SecP384r1MLKEM1024:MLKEM1024

${hsts}    Header always set X-Content-Type-Options "nosniff"
    DocumentRoot /var/www/html
</VirtualHost>`;
      }

      if (ctx.profile === 'compat') {
        return `# /etc/apache2/sites-available/${ctx.domain}-ssl.conf — Transitional Profile
<VirtualHost *:443>
    ServerName ${ctx.domain}
    Protocols h2 http/1.1

    SSLEngine on
    SSLCertificateFile      /etc/ssl/certs/${ctx.domain}-fullchain.pem
    SSLCertificateKeyFile   /etc/ssl/private/${ctx.domain}-privkey.pem

    SSLProtocol             -all +TLSv1.3 +TLSv1.2
    SSLCipherSuite          TLSv1.3 TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256
    SSLCipherSuite          ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305
    SSLHonorCipherOrder     off
    SSLSessionTickets       off

    SSLOpenSSLConfCmd       Curves X25519MLKEM768:X25519:secp256r1:secp384r1

${hsts}    Header always set X-Content-Type-Options "nosniff"
    DocumentRoot /var/www/html
</VirtualHost>`;
      }

      return `# /etc/apache2/sites-available/${ctx.domain}-ssl.conf — Hybrid Modern Profile
<VirtualHost *:443>
    ServerName ${ctx.domain}
    Protocols h2 http/1.1

    SSLEngine on
    SSLCertificateFile      /etc/ssl/certs/${ctx.domain}-fullchain.pem
    SSLCertificateKeyFile   /etc/ssl/private/${ctx.domain}-privkey.pem

    # TLS 1.3 required for ML-KEM key exchange
    SSLProtocol             -all +TLSv1.3
    SSLCipherSuite          TLSv1.3 TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256
    SSLHonorCipherOrder     off
    SSLSessionTickets       off

    # Prioritize hybrid X25519MLKEM768 with classical ECC fallback
    SSLOpenSSLConfCmd       Curves X25519MLKEM768:SecP256r1MLKEM768:X25519:secp256r1

${hsts}    Header always set X-Content-Type-Options "nosniff"
    DocumentRoot /var/www/html
</VirtualHost>`;
    }
  },

  {
    id: 'haproxy',
    name: 'HAProxy',
    category: 'web',
    lang: 'haproxy',
    filename: 'haproxy-pqc.cfg',
    minVersion: 'HAProxy 3.0+ · OpenSSL 3.5+ / AWS-LC',
    supportLevel: 'native',
    supportLabel: 'Native OpenSSL 3.5+',
    tags: ['haproxy', 'load balancer', 'ssl-default-bind-curves', 'X25519MLKEM768'],
    summary:
      'Sets global and per-listener hybrid post-quantum curves using ssl-default-bind-curves (or bind curves) with OpenSSL 3.5+ or AWS-LC.',
    gotcha:
      'Run `haproxy -vv | grep -i ssl` to confirm OpenSSL 3.5+ or AWS-LC linkage. Test syntax with `haproxy -c -f /etc/haproxy/haproxy.cfg` before reload.',
    verify: (ctx) =>
      `openssl s_client -connect ${ctx.domain}:443 -servername ${ctx.domain} -tls1_3 -groups ${
        ctx.profile === 'cnsa2' ? 'SecP384r1MLKEM1024' : 'X25519MLKEM768'
      } -brief`,
    render: (ctx) => {
      const hsts = ctx.hsts
        ? `    http-response set-header Strict-Transport-Security "max-age=63072000; includeSubDomains; preload"\n`
        : '';

      if (ctx.profile === 'cnsa2') {
        return `# /etc/haproxy/haproxy.cfg — CNSA 2.0 Strict Profile
global
    ssl-default-bind-ciphersuites TLS_AES_256_GCM_SHA384
    ssl-default-bind-options ssl-min-ver TLSv1.3 no-tls-tickets
    ssl-default-bind-curves SecP384r1MLKEM1024:MLKEM1024

    ssl-default-server-ciphersuites TLS_AES_256_GCM_SHA384
    ssl-default-server-options ssl-min-ver TLSv1.3 no-tls-tickets
    ssl-default-server-curves SecP384r1MLKEM1024:MLKEM1024

frontend https_in
    mode http
    bind :443 ssl crt /etc/haproxy/certs/${ctx.domain}.pem alpn h2,http/1.1
${hsts}    default_backend app_servers`;
      }

      if (ctx.profile === 'compat') {
        return `# /etc/haproxy/haproxy.cfg — Transitional (PQ + Hardened TLS 1.2)
global
    ssl-default-bind-ciphersuites TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256
    ssl-default-bind-ciphers ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305
    ssl-default-bind-options ssl-min-ver TLSv1.2 no-tls-tickets
    ssl-default-bind-curves X25519MLKEM768:X25519:prime256v1:secp384r1

frontend https_in
    mode http
    bind :443 ssl crt /etc/haproxy/certs/${ctx.domain}.pem alpn h2,http/1.1
${hsts}    default_backend app_servers`;
      }

      return `# /etc/haproxy/haproxy.cfg — Hybrid Modern Profile (Recommended)
global
    ssl-default-bind-ciphersuites TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256
    ssl-default-bind-options ssl-min-ver TLSv1.3 no-tls-tickets
    ssl-default-bind-curves X25519MLKEM768:SecP256r1MLKEM768:X25519:prime256v1

    # Also protect backend mTLS / upstream hops against HNDL
    ssl-default-server-options ssl-min-ver TLSv1.3 no-tls-tickets
    ssl-default-server-curves X25519MLKEM768:X25519:prime256v1

frontend https_in
    mode http
    bind :443 ssl crt /etc/haproxy/certs/${ctx.domain}.pem alpn h2,http/1.1
${hsts}    default_backend app_servers`;
    }
  },

  {
    id: 'caddy',
    name: 'Caddy',
    category: 'web',
    lang: 'caddy',
    filename: 'Caddyfile',
    minVersion: 'Caddy 2.10+ · Built with Go 1.24+',
    supportLevel: 'default',
    supportLabel: 'Enabled by Default (Go 1.24+)',
    tags: ['caddy', 'go', 'automatic https', 'X25519MLKEM768', 'tls 1.3'],
    summary:
      'Caddy uses Go’s native crypto/tls stack, which negotiates X25519MLKEM768 by default since Go 1.24 with zero OpenSSL dependency.',
    gotcha:
      'Verify Go build version via `caddy build-info | grep ^go`. Go 1.24+ enables X25519MLKEM768 automatically unless GODEBUG=tlsmlkem=0 is set.',
    verify: (ctx) =>
      `openssl s_client -connect ${ctx.domain}:443 -servername ${ctx.domain} -tls1_3 -groups X25519MLKEM768 -brief`,
    render: (ctx) => {
      const hsts = ctx.hsts
        ? `        Strict-Transport-Security "max-age=63072000; includeSubDomains; preload"\n`
        : '';

      if (ctx.profile === 'cnsa2') {
        return `# Caddyfile — Strict TLS 1.3 + Post-Quantum Hybrid
# Note: Go crypto/tls supports X25519MLKEM768 natively; for strict CNSA 2.0
# Level 5 (SecP384r1MLKEM1024), terminate via OpenSSL 3.5+ (NGINX/HAProxy/Envoy).
${ctx.domain} {
    tls {
        protocols tls1.3
        curves x25519mlkem768 secp384r1
    }

    header {
${hsts}        X-Content-Type-Options "nosniff"
        X-Frame-Options "DENY"
        -Server
    }

    reverse_proxy 127.0.0.1:8080
}`;
      }

      if (ctx.profile === 'compat') {
        return `# Caddyfile — Transitional (TLS 1.3 PQ Default + TLS 1.2 Fallback)
${ctx.domain} {
    tls {
        protocols tls1.2 tls1.3
        # Go 1.24+ negotiates X25519MLKEM768 automatically on TLS 1.3
    }

    header {
${hsts}        X-Content-Type-Options "nosniff"
        -Server
    }

    reverse_proxy 127.0.0.1:8080
}`;
      }

      return `# Caddyfile — Hybrid Modern Profile (Go 1.24+ Native X25519MLKEM768)
${ctx.domain} {
    tls {
        protocols tls1.3
        # X25519MLKEM768 is negotiated by default in Go 1.24+ crypto/tls
    }

    header {
${hsts}        X-Content-Type-Options "nosniff"
        -Server
    }

    reverse_proxy 127.0.0.1:8080
}`;
    }
  },

  {
    id: 'envoy',
    name: 'Envoy Proxy / Istio',
    category: 'web',
    lang: 'yaml',
    filename: 'envoy-pqc-tls.yaml',
    minVersion: 'Envoy 1.33+ · BoringSSL PQ',
    supportLevel: 'native',
    supportLabel: 'Native BoringSSL',
    tags: ['envoy', 'istio', 'service mesh', 'boringssl', 'kubernetes', 'X25519MLKEM768'],
    summary:
      'Configures Envoy DownstreamTlsContext / UpstreamTlsContext to enforce TLS 1.3 and hybrid ML-KEM via BoringSSL for ingress and service-mesh mTLS.',
    gotcha:
      'In Istio/Kubernetes meshes, apply the same ecdh_curves to both ingress gateways and east-west sidecar mTLS to prevent intra-cluster traffic harvesting.',
    verify: (ctx) =>
      `openssl s_client -connect ${ctx.domain}:443 -servername ${ctx.domain} -tls1_3 -groups X25519MLKEM768 -brief`,
    render: (ctx) => {
      const minVer = ctx.profile === 'compat' ? 'TLSv1_2' : 'TLSv1_3';
      const curves =
        ctx.profile === 'cnsa2'
          ? `              - "SecP384r1MLKEM1024"\n              - "X25519MLKEM768"`
          : `              - "X25519MLKEM768"\n              - "X25519"\n              - "P-256"`;

      return `# envoy-pqc-tls.yaml — Envoy Proxy ${ctx.profile.toUpperCase()} Profile
transport_socket:
  name: envoy.transport_sockets.tls
  typed_config:
    "@type": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.DownstreamTlsContext
    common_tls_context:
      alpn_protocols: ["h2", "http/1.1"]
      tls_params:
        tls_minimum_protocol_version: ${minVer}
        tls_maximum_protocol_version: TLSv1_3
        ecdh_curves:
${curves}
      tls_certificates:
        - certificate_chain:
            filename: "/etc/ssl/certs/${ctx.domain}-fullchain.pem"
          private_key:
            filename: "/etc/ssl/private/${ctx.domain}-privkey.pem"`;
    }
  },

  {
    id: 'traefik',
    name: 'Traefik',
    category: 'web',
    lang: 'yaml',
    filename: 'traefik-pqc-tls.yml',
    minVersion: 'Traefik v3.4+ · Go 1.24+',
    supportLevel: 'default',
    supportLabel: 'Native Go 1.24+',
    tags: ['traefik', 'docker', 'kubernetes', 'ingress', 'go', 'tls 1.3'],
    summary:
      'Enforces TLS 1.3 with hybrid ML-KEM key exchange in Traefik dynamic configuration (file provider or Kubernetes TLSOption CRD).',
    gotcha:
      'Traefik relies on Go’s crypto/tls runtime; ensure your container image is built with Go 1.24+ (`traefik version`).',
    verify: (ctx) =>
      `openssl s_client -connect ${ctx.domain}:443 -servername ${ctx.domain} -tls1_3 -groups X25519MLKEM768 -brief`,
    render: (ctx) => {
      const minVer = ctx.profile === 'compat' ? 'VersionTLS12' : 'VersionTLS13';
      const curves =
        ctx.profile === 'cnsa2'
          ? `        - X25519MLKEM768\n        - CurveP384`
          : `        - X25519MLKEM768\n        - X25519\n        - CurveP256`;

      return `# dynamic/tls-pqc.yml — Traefik Dynamic TLS Config (${ctx.profile.toUpperCase()})
tls:
  options:
    default:
      minVersion: ${minVer}
      sniStrict: true
      curvePreferences:
${curves}${
        ctx.profile === 'compat'
          ? `
      cipherSuites:
        - TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
        - TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
        - TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256`
          : ''
      }`;
    }
  },

  // =========================================================================
  // 2. CLOUD PROVIDERS & EDGE CDNS
  // =========================================================================
  {
    id: 'aws',
    name: 'AWS (ALB / NLB / CloudFront)',
    category: 'cloud',
    lang: 'hcl',
    filename: 'aws-pqc-tls.tf',
    minVersion: 'AWS PQ Policies (2025-09+)',
    supportLevel: 'native',
    supportLabel: 'Opt-In ALB · Default CloudFront',
    tags: ['aws', 'alb', 'nlb', 'cloudfront', 'terraform', 'kms', 'fips', 'ELBSecurityPolicy'],
    summary:
      'Terraform + CLI configuration enabling AWS hybrid ML-KEM policies on Application Load Balancers and CloudFront viewer TLS.',
    gotcha:
      'CRITICAL IaC GOTCHA: Terraform, CDK, and CloudFormation still default ALB listeners to legacy ELBSecurityPolicy-2016-08 unless ssl_policy is explicitly pinned!',
    verify: (ctx) =>
      `aws elbv2 describe-listeners --load-balancer-arn <ALB_ARN> --query 'Listeners[*].SslPolicy' && openssl s_client -connect ${ctx.domain}:443 -tls1_3 -groups X25519MLKEM768 -brief`,
    render: (ctx) => {
      const albPolicy =
        ctx.profile === 'cnsa2'
          ? 'ELBSecurityPolicy-TLS13-1-2-Res-FIPS-PQ-2025-09'
          : ctx.profile === 'compat'
          ? 'ELBSecurityPolicy-TLS13-1-2-PQ-2025-09'
          : 'ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09';

      const cfPolicy =
        ctx.profile === 'compat' ? 'TLSv1.2_2021' : 'TLS1.3_2025';

      return `# aws-pqc-tls.tf — AWS ALB + CloudFront Post-Quantum TLS (${ctx.profile.toUpperCase()})
resource "aws_lb_listener" "https_pqc" {
  load_balancer_arn = aws_lb.main.arn
  port              = 443
  protocol          = "HTTPS"
  certificate_arn   = aws_acm_certificate.main.arn

  # Explicit PQ policy (supports X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024)
  ssl_policy = "${albPolicy}"

  default_action {
    type             = "forward"
    target_group_arn = aws_lb_target_group.app.arn
  }
}

# CloudFront: Hybrid ML-KEM is enabled across policies; TLS1.3_2025 enforces TLS 1.3 only
resource "aws_cloudfront_distribution" "edge" {
  enabled = true
  aliases = ["${ctx.domain}"]

  viewer_certificate {
    acm_certificate_arn      = aws_acm_certificate.us_east_1.arn
    ssl_support_method       = "sni-only"
    minimum_protocol_version = "${cfPolicy}"
  }
  # ... origins & cache behaviors ...
}

# Quick AWS CLI audit across all ALBs in current region:
# aws elbv2 describe-load-balancers --query 'LoadBalancers[*].LoadBalancerArn' --output text | \\
#   xargs -n1 aws elbv2 describe-listeners --load-balancer-arn --query 'Listeners[?Protocol==\`HTTPS\`].[ListenerArn,SslPolicy]'`;
    }
  },

  {
    id: 'gcp',
    name: 'Google Cloud (Cloud Load Balancing)',
    category: 'cloud',
    lang: 'bash',
    filename: 'gcp-pqc-ssl-policy.sh',
    minVersion: 'GCP Global / Regional App LB',
    supportLevel: 'native',
    supportLabel: 'X25519MLKEM768 Supported',
    tags: ['gcp', 'google cloud', 'load balancer', 'ssl-policy', 'gcloud', 'terraform'],
    summary:
      'Creates and attaches a hardened TLS 1.3 SSL policy on Google Cloud Application Load Balancers with hybrid X25519MLKEM768 key exchange.',
    gotcha:
      'GCP TLS 1.3 policies automatically negotiate X25519MLKEM768 on Google Front Ends (GFEs). Avoid COMPATIBLE profile if enforcing strict PQ.',
    verify: (ctx) =>
      `gcloud compute ssl-policies describe pqc-tls-policy && openssl s_client -connect ${ctx.domain}:443 -servername ${ctx.domain} -tls1_3 -groups X25519MLKEM768 -brief`,
    render: (ctx) => {
      const profileName = ctx.profile === 'compat' ? 'MODERN' : 'RESTRICTED';
      const minTls = ctx.profile === 'compat' ? 'TLS_1_2' : 'TLS_1_3';

      return `# gcp-pqc-ssl-policy.sh — Google Cloud Load Balancing (${ctx.profile.toUpperCase()})
# 1. Create hardened SSL Policy (GFE negotiates X25519MLKEM768 on TLS 1.3)
gcloud compute ssl-policies create pqc-tls-policy \\
  --profile=${profileName} \\
  --min-tls-version=${minTls} \\
  --global

# 2. Attach SSL policy to Target HTTPS Proxy
gcloud compute target-https-proxies update my-https-proxy \\
  --ssl-policy=pqc-tls-policy \\
  --global

# --- Equivalent Terraform (google_compute_ssl_policy) ---
# resource "google_compute_ssl_policy" "pqc" {
#   name            = "pqc-tls-policy"
#   profile         = "${profileName}"
#   min_tls_version = "${minTls}"
# }`;
    }
  },

  {
    id: 'azure',
    name: 'Microsoft Azure (Front Door)',
    category: 'cloud',
    lang: 'bash',
    filename: 'azure-frontdoor-pqc.sh',
    minVersion: 'Azure Front Door Standard / Premium',
    supportLevel: 'default',
    supportLabel: 'Default on TLS 1.3 Standard',
    tags: ['azure', 'front door', 'microsoft', 'bicep', 'az cli', 'SecP384r1MLKEM1024'],
    summary:
      'Enforces TLS 1.3 with hybrid ML-KEM (X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024) on Azure Front Door custom domains.',
    gotcha:
      'Front Door PQC protects client-to-edge connections; separately harden origin TLS (NGINX/App Service/AKS) to protect edge-to-origin traffic.',
    verify: (ctx) =>
      `openssl s_client -connect ${ctx.domain}:443 -servername ${ctx.domain} -tls1_3 -groups ${
        ctx.profile === 'cnsa2' ? 'SecP384r1MLKEM1024' : 'X25519MLKEM768'
      } -brief`,
    render: (ctx) => {
      const minTls = ctx.profile === 'compat' ? 'TLS12' : 'TLS13';
      const cipherSet =
        ctx.profile === 'cnsa2'
          ? 'TLS_AES_256_GCM_SHA384'
          : 'TLS_AES_256_GCM_SHA384,TLS_AES_128_GCM_SHA256';

      return `# azure-frontdoor-pqc.sh — Azure Front Door (${ctx.profile.toUpperCase()})
# Azure Front Door TLS 1.3 Standard policy negotiates:
#   X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024

az afd custom-domain update \\
  --resource-group my-security-rg \\
  --profile-name my-frontdoor-profile \\
  --custom-domain-name "${ctx.domain.replace(/\./g, '-')}" \\
  --minimum-tls-version ${minTls} \\
  --certificate-type ManagedCertificate

# Bicep snippet for TLS 1.3 + Cipher Policy enforcement:
# tlsSettings: {
#   certificateType: 'ManagedCertificate'
#   minimumTlsVersion: '${minTls}'
#   cipherSuiteSetType: '${ctx.profile === 'cnsa2' ? 'Customized' : 'TLS13_2025_05'}'
#   // CNSA 2.0 custom cipher: ${cipherSet}
# }`;
    }
  },

  {
    id: 'cloudflare',
    name: 'Cloudflare',
    category: 'cloud',
    lang: 'hcl',
    filename: 'cloudflare-pqc.tf',
    minVersion: 'All Cloudflare Plans',
    supportLevel: 'default',
    supportLabel: 'Default Edge + Origin PQ',
    tags: ['cloudflare', 'cdn', 'waf', 'terraform', 'X25519MLKEM768', 'tls 1.3'],
    summary:
      'Enforces TLS 1.3, Full (Strict) origin encryption, and post-quantum key agreement from browser to edge and edge to origin.',
    gotcha:
      'Cloudflare negotiates X25519MLKEM768 on >70% of browser traffic by default, AND also offers X25519MLKEM768 to origin servers that support OpenSSL 3.5+.',
    verify: (ctx) =>
      `curl -s https://${ctx.domain}/cdn-cgi/trace | grep -E 'tls=|kex='`,
    render: (ctx) => {
      const minTls = ctx.profile === 'compat' ? '1.2' : '1.3';
      const hstsBlock = ctx.hsts
        ? `      strict_transport_security {
        enabled            = true
        max_age            = 63072000
        include_subdomains = true
        preload            = true
      }`
        : `      strict_transport_security {
        enabled = false
      }`;

      return `# cloudflare-pqc.tf — Cloudflare Zone Hardening (${ctx.profile.toUpperCase()})
resource "cloudflare_zone_settings_override" "pqc_hardening" {
  zone_id = var.cloudflare_zone_id

  settings {
    ssl                      = "strict"
    tls_1_3                  = "on"
    min_tls_version          = "${minTls}"
    always_use_https         = "on"
    automatic_https_rewrites = "on"
    opportunistic_encryption = "on"

    security_header {
${hstsBlock}
    }
  }
}

# Verify negotiated post-quantum key exchange at Cloudflare edge:
# curl -s https://${ctx.domain}/cdn-cgi/trace | grep -E "tls=|kex="
# Expected: tls=TLSv1.3  kex=X25519MLKEM768`;
    }
  },

  // =========================================================================
  // 3. SSH, VPN & MAIL INFRASTRUCTURE
  // =========================================================================
  {
    id: 'openssh',
    name: 'OpenSSH (Server & Client)',
    category: 'infra',
    lang: 'ini',
    filename: '99-pqc-sshd.conf',
    minVersion: 'OpenSSH 10.0+ (9.9+ partial)',
    supportLevel: 'default',
    supportLabel: 'Default in OpenSSH 10.0+',
    tags: ['ssh', 'openssh', 'sshd_config', 'mlkem768x25519-sha256', 'sntrup761x25519'],
    summary:
      'Enforces NIST FIPS 203 mlkem768x25519-sha256 hybrid KEX (with sntrup761x25519 fallback) and audits non-PQ clients via WarnWeakCrypto.',
    gotcha:
      'Older hardening scripts that pin `KexAlgorithms curve25519-sha256` inadvertently DISABLE OpenSSH 10’s built-in post-quantum KEX! Always audit /etc/ssh/sshd_config.d/.',
    verify: (ctx) =>
      `sudo sshd -T | grep -i kexalgorithms && ssh -vv ${ctx.domain} 2>&1 | grep "kex: algorithm:"`,
    render: (ctx) => {
      if (ctx.profile === 'cnsa2') {
        return `# /etc/ssh/sshd_config.d/99-pqc.conf — Strict Post-Quantum SSH Only
# Requires OpenSSH 10.0+ on both server and connecting clients
KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com

# Quantum-resistant symmetric ciphers & AEAD (AES-256)
Ciphers aes256-gcm@openssh.com,chacha20-poly1305@openssh.com
MACs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com
HostKeyAlgorithms ssh-ed25519,rsa-sha2-512

# Reject password auth & warn on any weak crypto negotiation
PasswordAuthentication no
PermitRootLogin prohibit-password`;
      }

      if (ctx.profile === 'compat') {
        return `# /etc/ssh/sshd_config.d/99-pqc.conf — Transitional (PQ Preferred + Curve25519)
KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com,curve25519-sha256,curve25519-sha256@libssh.org

Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes128-gcm@openssh.com
MACs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com`;
      }

      return `# /etc/ssh/sshd_config.d/99-pqc.conf — Hybrid Modern Profile (Recommended)
# OpenSSH 10.0+ defaults to mlkem768x25519-sha256; explicit drop-in overrides legacy baselines
KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com,curve25519-sha256

Ciphers aes256-gcm@openssh.com,chacha20-poly1305@openssh.com
MACs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com
HostKeyAlgorithms ssh-ed25519,ecdsa-sha2-nistp384

# --- Client (~/.ssh/config) ---
# Host *
#     KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,curve25519-sha256
#     WarnWeakCrypto yes`;
    }
  },

  {
    id: 'wireguard',
    name: 'WireGuard + Rosenpass',
    category: 'infra',
    lang: 'bash',
    filename: 'rosenpass-wg-pqc.sh',
    minVersion: 'WireGuard + Rosenpass 0.2.2+',
    supportLevel: 'hybrid',
    supportLabel: 'Hybrid PQ-PSK Sidecar',
    tags: ['wireguard', 'rosenpass', 'vpn', 'mceliece', 'ml-kem', 'psk'],
    summary:
      'Augments WireGuard’s classical X25519 Noise handshake with Rosenpass (Classic McEliece + ML-KEM) rotating fresh post-quantum PSKs every ~2 minutes.',
    gotcha:
      'Rosenpass uses UDP port 9999 alongside WireGuard UDP 51820. Classic McEliece public keys are large (~524 KB on disk, exchanged out-of-band); lower wg0 MTU to 1380 if traversing restrictive WANs.',
    verify: () =>
      `sudo wg show wg0 preshared-keys && systemctl status rosenpass`,
    render: (ctx) => `# rosenpass-wg-pqc.sh — Post-Quantum WireGuard via Rosenpass (${ctx.profile.toUpperCase()})
# 1. Generate Rosenpass post-quantum keypairs on Server & Peer
rp genkey /etc/rosenpass/server.rosenpass-secret
rp pubkey /etc/rosenpass/server.rosenpass-secret /etc/rosenpass/server.rosenpass-public

# 2. Run Rosenpass daemon rotating PQ PresharedKeys into WireGuard interface wg0
rosenpass exchange \\
  public-key /etc/rosenpass/server.rosenpass-public \\
  secret-key /etc/rosenpass/server.rosenpass-secret \\
  listen 0.0.0.0:9999 \\
  verbose \\
  peer public-key /etc/rosenpass/client.rosenpass-public \\
       endpoint ${ctx.domain}:9999 \\
       outfile /run/rosenpass/wg0-peer.psk \\
       wg wg0 <CLIENT_WG_PUBLIC_KEY>

# 3. Ensure WireGuard MTU accommodates encapsulation cleanly (/etc/wireguard/wg0.conf)
# [Interface]
# MTU = 1380
# ListenPort = 51820`
  },

  {
    id: 'strongswan',
    name: 'strongSwan (IKEv2 IPsec)',
    category: 'infra',
    lang: 'ini',
    filename: 'swanctl-pqc.conf',
    minVersion: 'strongSwan 6.0+ · ml plugin (OpenSSL 3.5+)',
    supportLevel: 'native',
    supportLabel: 'Native RFC 9370 ML-KEM',
    tags: ['strongswan', 'ipsec', 'ikev2', 'vpn', 'mlkem1024', 'mlkem768', 'rfc 9370'],
    summary:
      'Configures RFC 9370 Multiple Key Exchanges in IKEv2 combining classical ECDH with ML-KEM-768 or CNSA 2.0 ML-KEM-1024.',
    gotcha:
      'IKEv2 fragmentation MUST be enabled (`fragmentation = yes`) because ML-KEM-1024 key exchange payloads exceed standard 1500-byte Ethernet MTU.',
    verify: () =>
      `swanctl --list-algs | grep -i ml_kem && swanctl --list-sas`,
    render: (ctx) => {
      const proposal =
        ctx.profile === 'cnsa2'
          ? 'aes256gcm16-prfsha384-ecp384-ke1_mlkem1024'
          : ctx.profile === 'compat'
          ? 'aes256gcm16-prfsha384-x25519-ke1_mlkem768,aes256gcm16-prfsha384-ecp384'
          : 'aes256gcm16-prfsha384-x25519-ke1_mlkem768,aes256gcm16-prfsha384-ecp384-ke1_mlkem1024';

      const esp =
        ctx.profile === 'cnsa2'
          ? 'aes256gcm16-ecp384-ke1_mlkem1024'
          : 'aes256gcm16-x25519-ke1_mlkem768';

      return `# /etc/swanctl/conf.d/pqc-vpn.conf — strongSwan 6.0+ RFC 9370 IKEv2 (${ctx.profile.toUpperCase()})
connections {
  pqc-tunnel {
    version = 2
    fragmentation = yes
    proposals = ${proposal}

    local {
      auth = pubkey
      certs = ${ctx.domain}.pem
      id = ${ctx.domain}
    }
    remote {
      auth = pubkey
    }
    children {
      net-pqc {
        esp_proposals = ${esp}
        rekey_time = 1h
      }
    }
  }
}`;
    }
  },

  {
    id: 'postfix',
    name: 'Postfix 3.10+ & Dovecot',
    category: 'infra',
    lang: 'ini',
    filename: 'postfix-dovecot-pqc.cf',
    minVersion: 'Postfix 3.10+ · Dovecot 2.4+ · OpenSSL 3.5+',
    supportLevel: 'native',
    supportLabel: 'Native OpenSSL 3.5+',
    tags: ['postfix', 'dovecot', 'smtp', 'imap', 'mail', 'starttls', 'tls_eecdh_auto_curves'],
    summary:
      'Enables hybrid X25519MLKEM768 key exchange for MTA-to-MTA SMTP (STARTTLS) and IMAP/Submission using Postfix 3.10+ tls_eecdh_auto_curves.',
    gotcha:
      'Do NOT force mandatory TLSv1.3 on port 25 inbound SMTP or you will bounce mail from legacy MTAs! Keep port 25 opportunistic (`may`) with PQ preferred, and enforce TLS 1.3 on Submission (587/465) and IMAPS (993).',
    verify: (ctx) =>
      `openssl s_client -tls1_3 -groups X25519MLKEM768 -starttls smtp -connect mail.${ctx.domain}:25 -brief`,
    render: (ctx) => {
      const curves =
        ctx.profile === 'cnsa2'
          ? 'SecP384r1MLKEM1024 X25519MLKEM768 secp384r1'
          : 'X25519MLKEM768 X25519 prime256v1 secp384r1';

      const dovecotCurves = curves.replace(/ /g, ':');
      const minProto = ctx.profile === 'compat' ? 'TLSv1.2' : 'TLSv1.3';

      return `# /etc/postfix/main.cf — Postfix 3.10+ with OpenSSL 3.5+ (${ctx.profile.toUpperCase()})
# Explicit PQC curve list (Postfix 3.10+ supports OpenSSL 3.5 group names directly)
tls_eecdh_auto_curves = ${curves}

# Opportunistic TLS on Port 25 (interoperable MTA-to-MTA, prefers PQ TLS 1.3)
smtpd_tls_security_level = may
smtp_tls_security_level  = dane
smtp_dns_support_level   = dnssec
smtpd_tls_protocols      = >=TLSv1.2
smtp_tls_protocols       = >=TLSv1.2
smtpd_tls_mandatory_protocols = >=${minProto}
smtpd_tls_ciphers        = high
smtpd_tls_exclude_ciphers = aNULL, MD5, RC4, 3DES, DES, SEED, IDEA

# --- /etc/dovecot/conf.d/10-ssl.conf (IMAPS 993 / Submission) ---
# ssl = required
# ssl_min_protocol = ${minProto}
# ssl_curve_list = ${dovecotCurves}
# ssl_cipher_list = ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384`;
    }
  },

  // =========================================================================
  // 4. LANGUAGES, FRAMEWORKS & RUNTIMES
  // =========================================================================
  {
    id: 'go',
    name: 'Go (crypto/tls & crypto/mlkem)',
    category: 'lang',
    lang: 'go',
    filename: 'pqc_tls.go',
    minVersion: 'Go 1.24 / 1.25+',
    supportLevel: 'default',
    supportLabel: 'Stdlib Native (Go 1.24+)',
    tags: ['go', 'golang', 'crypto/tls', 'crypto/mlkem', 'X25519MLKEM768', 'stdlib'],
    summary:
      'Uses Go’s zero-dependency standard library for hybrid TLS 1.3 (`tls.X25519MLKEM768`) and direct FIPS 203 ML-KEM encapsulation (`crypto/mlkem`).',
    gotcha:
      'Go 1.24+ negotiates X25519MLKEM768 automatically when CurvePreferences is nil. Only set CurvePreferences explicitly if you want to pin order or exclude classical curves.',
    verify: () => `go version && go doc crypto/mlkem`,
    render: (ctx) => {
      const mlkemFunc = ctx.profile === 'cnsa2' ? 'GenerateKey1024' : 'GenerateKey768';
      const minVer = ctx.profile === 'compat' ? 'tls.VersionTLS12' : 'tls.VersionTLS13';

      return `// pqc_tls.go — Go 1.24+ Native Post-Quantum TLS & ML-KEM (${ctx.profile.toUpperCase()})
package main

import (
    "crypto/mlkem"
    "crypto/tls"
    "log"
    "net/http"
)

func main() {
    // 1. Direct FIPS 203 ML-KEM Key Encapsulation (stdlib, zero CGo)
    dk, err := mlkem.${mlkemFunc}()
    if err != nil {
        log.Fatal(err)
    }
    ek := dk.EncapsulationKey()
    sharedSecret, ciphertext := ek.Encapsulate()
    _, _ = dk.Decapsulate(ciphertext) // matches sharedSecret

    // 2. Hardened HTTP/TLS Server with Hybrid ML-KEM
    tlsCfg := &tls.Config{
        MinVersion: ${minVer},
        CurvePreferences: []tls.CurveID{
            tls.X25519MLKEM768, // Hybrid ML-KEM-768 + X25519
            tls.X25519,
            tls.CurveP384,
        },
    }

    srv := &http.Server{
        Addr:      ":443",
        TLSConfig: tlsCfg,
    }
    log.Printf("Listening on https://${ctx.domain} (PQC TLS 1.3 ready)")
    log.Fatal(srv.ListenAndServeTLS("/etc/ssl/certs/fullchain.pem", "/etc/ssl/private/privkey.pem"))
}`;
    }
  },

  {
    id: 'nodejs',
    name: 'Node.js (v24.7+)',
    category: 'lang',
    lang: 'javascript',
    filename: 'pqc-server.mjs',
    minVersion: 'Node.js v24.7+ (OpenSSL 3.5+)',
    supportLevel: 'native',
    supportLabel: 'Native node:crypto',
    tags: ['node', 'nodejs', 'javascript', 'typescript', 'express', 'fastify', 'ml-kem', 'ml-dsa'],
    summary:
      'Configures Node.js HTTPS servers for hybrid ML-KEM TLS 1.3 and demonstrates native ML-KEM / ML-DSA primitives in node:crypto.',
    gotcha:
      'Check `node -p process.versions.openssl` — must be 3.5.0+ for native X25519MLKEM768, crypto.encapsulate(), and ML-DSA key generation.',
    verify: () =>
      `node -p "'Node ' + process.version + ' / OpenSSL ' + process.versions.openssl"`,
    render: (ctx) => {
      const ecdhCurve =
        ctx.profile === 'cnsa2'
          ? 'SecP384r1MLKEM1024:MLKEM1024'
          : 'X25519MLKEM768:X25519:prime256v1';
      const minVer = ctx.profile === 'compat' ? 'TLSv1.2' : 'TLSv1.3';
      const kemAlg = ctx.profile === 'cnsa2' ? 'ml-kem-1024' : 'ml-kem-768';
      const dsaAlg = ctx.profile === 'cnsa2' ? 'ml-dsa-87' : 'ml-dsa-65';

      return `// pqc-server.mjs — Node.js v24.7+ Post-Quantum TLS & Crypto (${ctx.profile.toUpperCase()})
import https from 'node:https';
import fs from 'node:fs';
import crypto from 'node:crypto';

// 1. Native FIPS 203 (ML-KEM) & FIPS 204 (ML-DSA)
const { publicKey: kemPub, privateKey: kemPriv } = crypto.generateKeyPairSync('${kemAlg}');
const { ciphertext, sharedKey } = crypto.encapsulate(kemPub);
const recovered = crypto.decapsulate(kemPriv, ciphertext);
console.assert(sharedKey.equals(recovered), 'ML-KEM shared secret mismatch');

const { publicKey: sigPub, privateKey: sigPriv } = crypto.generateKeyPairSync('${dsaAlg}');
const signature = crypto.sign(null, Buffer.from('CNSA 2.0 payload'), sigPriv);
const valid = crypto.verify(null, Buffer.from('CNSA 2.0 payload'), sigPub, signature);

// 2. HTTPS Server enforcing Hybrid Post-Quantum TLS
const server = https.createServer(
  {
    key: fs.readFileSync('/etc/ssl/private/${ctx.domain}-privkey.pem'),
    cert: fs.readFileSync('/etc/ssl/certs/${ctx.domain}-fullchain.pem'),
    minVersion: '${minVer}',
    ecdhCurve: '${ecdhCurve}',
  },
  (req, res) => {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ ok: true, dsaVerified: valid, host: '${ctx.domain}' }));
  }
);

server.listen(443);`;
    }
  },

  {
    id: 'rust',
    name: 'Rust (rustls)',
    category: 'lang',
    lang: 'rust',
    filename: 'pqc_tls.rs',
    minVersion: 'rustls 0.23.25+ · aws-lc-rs',
    supportLevel: 'native',
    supportLabel: 'Memory-Safe Native PQ',
    tags: ['rust', 'rustls', 'aws-lc-rs', 'tokio', 'axum', 'X25519MLKEM768'],
    summary:
      'Enables memory-safe hybrid X25519MLKEM768 TLS 1.3 in Rust servers and clients using rustls backed by the default aws-lc-rs crypto provider.',
    gotcha:
      'Ensure you use the default `aws_lc_rs` feature in `rustls` (not legacy `ring`, which lacks FIPS 203 ML-KEM support).',
    verify: () => `cargo tree -p rustls -p aws-lc-rs`,
    render: (ctx) => {
      const versions =
        ctx.profile === 'compat'
          ? '&[&rustls::version::TLS13, &rustls::version::TLS12]'
          : '&[&rustls::version::TLS13]';

      return `// pqc_tls.rs — Rust (rustls + aws-lc-rs) Post-Quantum TLS (${ctx.profile.toUpperCase()})
// Cargo.toml: rustls = { version = "0.23", features = ["aws_lc_rs", "prefer-post-quantum"] }
use std::sync::Arc;
use rustls::crypto::aws_lc_rs;
use rustls::{ServerConfig, pki_types::{CertificateDer, PrivateKeyDer}};

pub fn build_pqc_server_config(
    certs: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
) -> Result<Arc<ServerConfig>, rustls::Error> {
    // aws_lc_rs::default_provider() prioritizes X25519MLKEM768 with prefer-post-quantum
    let mut provider = aws_lc_rs::default_provider();
    provider.kx_groups = vec![
        aws_lc_rs::kx_group::X25519MLKEM768,
        aws_lc_rs::kx_group::X25519,
        aws_lc_rs::kx_group::SECP384R1,
    ];

    let config = ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(${versions})?
        .with_no_client_auth()
        .with_single_cert(certs, key)?;

    Ok(Arc::new(config))
}`;
    }
  },

  {
    id: 'python',
    name: 'Python (ssl + pyca/cryptography)',
    category: 'lang',
    lang: 'python',
    filename: 'pqc_tls.py',
    minVersion: 'Python 3.13+ (OpenSSL 3.5+) · cryptography 45+',
    supportLevel: 'native',
    supportLabel: 'OpenSSL 3.5+ Linked',
    tags: ['python', 'ssl', 'cryptography', 'fastapi', 'uvicorn', 'django', 'gunicorn'],
    summary:
      'Configures Python’s ssl.SSLContext for TLS 1.3 hybrid ML-KEM (for Uvicorn/Gunicorn/aiohttp) and verifies underlying OpenSSL 3.5+ availability.',
    gotcha:
      'Python’s standard `ssl` module inherits whatever OpenSSL your interpreter was compiled against. Verify with `python3 -c "import ssl; print(ssl.OPENSSL_VERSION)"`.',
    verify: () =>
      `python3 -c "import ssl; print(ssl.OPENSSL_VERSION)"`,
    render: (ctx) => {
      const minVer =
        ctx.profile === 'compat' ? 'ssl.TLSVersion.TLSv1_2' : 'ssl.TLSVersion.TLSv1_3';

      return `# pqc_tls.py — Python Post-Quantum TLS Context (${ctx.profile.toUpperCase()})
import ssl

def create_pqc_server_context(certfile: str, keyfile: str) -> ssl.SSLContext:
    """
    Requires Python compiled against OpenSSL 3.5+ (which negotiates
    X25519MLKEM768 by default in TLS 1.3).
    """
    if ssl.OPENSSL_VERSION_INFO < (3, 5, 0):
        raise RuntimeError(f"OpenSSL 3.5+ required for native ML-KEM; found {ssl.OPENSSL_VERSION}")

    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ${minVer}
    ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain(certfile=certfile, keyfile=keyfile)

    # Set system-wide OpenSSL 3.5 Groups in /etc/ssl/openssl.cnf for fine-grained
    # CNSA 2.0 pinning (e.g. Groups = SecP384r1MLKEM1024:MLKEM1024)
    return ctx

# Example verification of live TLS 1.3 connection to ${ctx.domain}:
if __name__ == "__main__":
    import socket
    client_ctx = ssl.create_default_context()
    client_ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    with socket.create_connection(("${ctx.domain}", 443)) as sock:
        with client_ctx.wrap_socket(sock, server_hostname="${ctx.domain}") as tls_sock:
            print("Protocol:", tls_sock.version(), "Cipher:", tls_sock.cipher())`;
    }
  },

  {
    id: 'java',
    name: 'Java (JDK 24+ JEP 496 / 497)',
    category: 'lang',
    lang: 'java',
    filename: 'PqcCryptoDemo.java',
    minVersion: 'OpenJDK 24+ (LTS: JDK 25)',
    supportLevel: 'native',
    supportLabel: 'Native JEP 496 & 497',
    tags: ['java', 'jdk 24', 'jdk 25', 'spring boot', 'jep 496', 'jep 497', 'ml-kem', 'ml-dsa'],
    summary:
      'Uses native JDK 24+ JCA/JSSE APIs for FIPS 203 ML-KEM (JEP 496), FIPS 204 ML-DSA (JEP 497), and hybrid X25519MLKEM768 TLS named groups.',
    gotcha:
      'No Bouncy Castle dependency needed on JDK 24/25+. Pass `-Djdk.tls.namedGroups=X25519MLKEM768,x25519,secp384r1` to Spring Boot / Tomcat / Jetty JVMs.',
    verify: () => `java -version`,
    render: (ctx) => {
      const kemSpec = ctx.profile === 'cnsa2' ? 'NamedParameterSpec.ML_KEM_1024' : 'NamedParameterSpec.ML_KEM_768';
      const dsaSpec = ctx.profile === 'cnsa2' ? 'NamedParameterSpec.ML_DSA_87' : 'NamedParameterSpec.ML_DSA_65';
      const groups =
        ctx.profile === 'cnsa2'
          ? 'SecP384r1MLKEM1024,X25519MLKEM768,secp384r1'
          : 'X25519MLKEM768,x25519,secp256r1';

      return `// PqcCryptoDemo.java — OpenJDK 24/25+ Native ML-KEM & ML-DSA (${ctx.profile.toUpperCase()})
// JVM flag for Tomcat / Netty / Spring Boot TLS 1.3:
//   -Djdk.tls.namedGroups=${groups}
import javax.crypto.KEM;
import java.security.*;
import java.security.spec.NamedParameterSpec;

public class PqcCryptoDemo {
    public static void main(String[] args) throws Exception {
        // 1. JEP 496 — FIPS 203 ML-KEM Key Encapsulation
        KeyPairGenerator kemKpg = KeyPairGenerator.getInstance("ML-KEM");
        kemKpg.initialize(${kemSpec});
        KeyPair kp = kemKpg.generateKeyPair();

        KEM kem = KEM.getInstance("ML-KEM");
        KEM.Encapsulated enc = kem.newEncapsulator(kp.getPublic()).encapsulate();
        var decSecret = kem.newDecapsulator(kp.getPrivate()).decapsulate(enc.encapsulation());

        // 2. JEP 497 — FIPS 204 ML-DSA Digital Signatures
        KeyPairGenerator dsaKpg = KeyPairGenerator.getInstance("ML-DSA");
        dsaKpg.initialize(${dsaSpec});
        KeyPair sigKp = dsaKpg.generateKeyPair();

        Signature signer = Signature.getInstance("ML-DSA");
        signer.initSign(sigKp.getPrivate());
        signer.update("CNSA 2.0 signed payload".getBytes());
        byte[] sig = signer.sign();

        System.out.println("ML-KEM secret bytes: " + decSecret.getEncoded().length + ", ML-DSA sig: " + sig.length);
    }
}`;
    }
  },

  {
    id: 'openssl',
    name: 'OpenSSL 3.5+ (System-Wide Policy)',
    category: 'lang',
    lang: 'ini',
    filename: 'openssl-pqc.cnf',
    minVersion: 'OpenSSL 3.5.0 LTS+',
    supportLevel: 'native',
    supportLabel: 'System-Wide Crypto Policy',
    tags: ['openssl', 'openssl.cnf', 'linux', 'ml-dsa', 'ml-kem', 'slh-dsa', 'system policy'],
    summary:
      'Sets host-wide default post-quantum TLS groups in openssl.cnf (affecting curl, Python, Ruby, PHP, Postfix, and linked daemons) plus ML-DSA / SLH-DSA key generation CLI.',
    gotcha:
      'Prefixing a group with `*` in OpenSSL 3.5 `Groups` sends its key_share proactively in the initial TLS 1.3 ClientHello (avoiding a HelloRetryRequest round-trip).',
    verify: () =>
      `openssl version && openssl list -kem-algorithms | grep -i ml-kem`,
    render: (ctx) => {
      const groups =
        ctx.profile === 'cnsa2'
          ? '*SecP384r1MLKEM1024:MLKEM1024:secp384r1'
          : '*X25519MLKEM768:*X25519:SecP256r1MLKEM768:prime256v1';
      const minProto = ctx.profile === 'compat' ? 'TLSv1.2' : 'TLSv1.3';
      const dsaAlg = ctx.profile === 'cnsa2' ? 'ML-DSA-87' : 'ML-DSA-65';

      return `# /etc/ssl/openssl-pqc.cnf — System-Wide OpenSSL 3.5+ PQC Policy (${ctx.profile.toUpperCase()})
openssl_conf = openssl_init

[openssl_init]
ssl_conf = ssl_sect

[ssl_sect]
system_default = system_default_sect

[system_default_sect]
MinProtocol = ${minProto}
# '*' sends key_share proactively in TLS 1.3 ClientHello (zero extra RTT)
Groups = ${groups}${
        ctx.profile === 'cnsa2' ? '\nCiphersuites = TLS_AES_256_GCM_SHA384' : ''
      }

# --- Generate Native FIPS 204 / 205 Keys & Self-Signed Cert (OpenSSL 3.5+) ---
# openssl genpkey -algorithm ${dsaAlg} -out ${ctx.domain}-mldsa.key
# openssl req -new -x509 -key ${ctx.domain}-mldsa.key -out ${ctx.domain}-mldsa.crt -days 90 -subj "/CN=${ctx.domain}"
# openssl genpkey -algorithm SLH-DSA-SHA2-256f -out root-ca-slhdsa.key`;
    }
  }
];
