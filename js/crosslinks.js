(function (root, factory) {
  const api = factory();
  if (typeof module === 'object' && module.exports) module.exports = api;
  if (root) root.PqcCrosslinks = api;
})(typeof globalThis !== 'undefined' ? globalThis : this, function () {
  'use strict';

  const VENDOR_TO_CONFIGS = {
    amazon: [
      'aws',
      'aws-alb-nlb-pqc',
      'aws-kms-pca-cloudhsm',
      'aws-kms-mldsa',
      'aws-kms-mldsa-pqc',
      'aws-vpn-transfer-audit',
      'eks-aws-lb-controller'
    ],
    google: ['gcp', 'gcp-cloud-lb-pqc', 'gcp-kms-pqc'],
    microsoft: [
      'azure',
      'azure-frontdoor-appgw-pqc',
      'azure-front-door-pqc',
      'windows-schannel',
      'bitlocker',
      'dotnet',
      'dotnet-yarp-kestrel-pqc'
    ],
    cloudflare: ['cloudflare', 'cloudflare-tunnel-pqc'],
    f5: ['f5-bigip-pqc', 'nginx'],
    fastly: ['fastly-tls-pqc'],
    oracle: ['oci-apigw-lb-pqc', 'java', 'mysql-mariadb-tls'],
    scaleway: ['scaleway-kms-pqc'],
    kubernetes: [
      'k8s-control-plane',
      'k8s-gateway-api-tls',
      'k8s-envoy-gateway',
      'k8s-istio-mesh',
      'k8s-ingress-nginx',
      'coredns-dot-k8s',
      'argocd-gitops-pqc',
      'cert-manager',
      'harbor-registry-pqc',
      'contour-envoy-pqc',
      'traefik-v35-k8s-pqc',
      'envoy',
      'eks-aws-lb-controller'
    ],
    'cilium-linkerd': ['cilium-k8s-pqc', 'linkerd-mesh-pqc'],
    docker: ['docker-daemon-tls'],
    'sigstore-docker': ['cosign-sigstore-mldsa', 'docker-daemon-tls'],
    redhat: ['openshift-rhel-pqc', 'ansible-ssh-pqc'],
    canonical: ['ubuntu-debian-openssl35-pqc'],
    debian: ['ubuntu-debian-openssl35-pqc'],
    'freebsd-opnsense': ['freebsd15-pqc', 'opnsense-pqc'],
    openssl: [
      'openssl',
      'openssl-fips359-pqc',
      'openssl-mldsa-signing',
      'openssl-cmp-mldsa-pqc',
      'curl-openssl-audit'
    ],
    apple: ['apple-cryptokit-pqc'],
    go: ['go', 'go-hpke-xwing-pqc'],
    nodejs: ['nodejs'],
    rustls: ['rust'],
    'aws-lc-rs': ['aws-lc-rs-rust-pqc'],
    wolfssl: ['wolfssl-c-pqc'],
    bouncycastle: ['bouncycastle-java-pqc'],
    php: ['php-openssl'],
    gnutls: ['gnutls-system-pqc'],
    botan: ['botan-cpp-pqc'],
    erlang: ['elixir-erlang-otp-pqc', 'rabbitmq-tls'],
    'open-quantum-safe': ['liboqs-c-pqc'],
    haproxy: ['haproxy'],
    caddy: ['caddy'],
    kong: ['kong-gateway'],
    netscaler: ['netscaler-pqc'],
    varnish: ['varnish-hitch-pqc'],
    apisix: ['apisix-tls-pqc'],
    tyk: ['tyk-gateway-pqc'],
    keycloak: ['keycloak-tls-pqc'],
    tailscale: ['tailscale'],
    rosenpass: ['rosenpass-wireguard-pqc', 'wireguard'],
    strongswan: ['strongswan'],
    gitlab: ['gitlab-omnibus'],
    github: ['github-actions-pqc-audit'],
    confluent: ['kafka-tls'],
    openvpn: ['openvpn-pqc'],
    proxmox: ['proxmox-pve-tls'],
    grafana: ['grafana-prometheus-tls'],
    prometheus: ['grafana-prometheus-tls'],
    arista: ['arista-eos-pqc'],
    paloalto: ['paloalto-panos-pqc'],
    fortinet: ['fortinet-fortios-pqc'],
    checkpoint: ['checkpoint-r82-pqc'],
    cisco: ['cisco-iosxe-pqc'],
    juniper: ['juniper-junos-pqc'],
    elastic: ['elastic-beats-pqc'],
    mikrotik: ['mikrotik-routeros-pqc'],
    hashicorp: ['hashicorp-vault'],
    postgresql: ['postgresql-tls'],
    supabase: ['hosted-db-api-audit'],
    planetscale: ['hosted-db-api-audit'],
    neon: ['hosted-db-api-audit'],
    cockroachdb: ['cockroachdb-tls-pqc', 'hosted-db-api-audit'],
    'redis-valkey': ['redis-valkey-tls'],
    letsencrypt: ['acme-certbot-p384'],
    age: ['age-sops-pqc'],
    'gnupg-openpgp': ['gnupg-openpgp-pqc'],
    sequoia: ['gnupg-openpgp-pqc'],
    clickhouse: ['clickhouse-tls'],
    'minio-ceph': ['minio-s3-tls'],
    opensearch: ['opensearch-tls-pqc'],
    smallstep: ['step-ca-p384-pqc'],
    keyfactor: ['ejbca-signserver-mldsa'],
    mongodb: ['mongodb-tls-pqc'],
    snowflake: ['snowflake-jdbc-pqc'],
    securosys: ['securosys-primus-hsm-pqc']
  };

  const CONFIG_TO_VENDORS = Object.create(null);
  for (const [vendorId, configIds] of Object.entries(VENDOR_TO_CONFIGS)) {
    for (const configId of configIds) {
      if (!CONFIG_TO_VENDORS[configId]) CONFIG_TO_VENDORS[configId] = [];
      if (!CONFIG_TO_VENDORS[configId].includes(vendorId)) {
        CONFIG_TO_VENDORS[configId].push(vendorId);
      }
    }
  }

  const FALLBACK_CONFIG_IDS = ['nginx', 'caddy', 'haproxy', 'aws', 'cloudflare'];

  const STACK_RULES = [
    {
      label: 'Cloudflare',
      configIds: ['cloudflare', 'cloudflare-tunnel-pqc'],
      match: (h) => Boolean(h['cf-ray']) || /\bcloudflare\b/i.test(h.server || '')
    },
    {
      label: 'AWS (CloudFront / ALB)',
      configIds: ['aws', 'aws-alb-nlb-pqc'],
      match: (h) =>
        Boolean(h['x-amz-cf-id'] || h['x-amz-cf-pop']) ||
        /cloudfront/i.test(h.via || '') ||
        /cloudfront|awselb|amazons3/i.test(h.server || '')
    },
    {
      label: 'Fastly',
      configIds: ['fastly-tls-pqc'],
      match: (h) =>
        Boolean(h['x-fastly-request-id']) ||
        (/cache-/i.test(h['x-served-by'] || '') && (/varnish/i.test(h.via || '') || Boolean(h['x-cache']))) ||
        /\bfastly\b/i.test(h.server || '')
    },
    {
      label: 'Microsoft Azure Front Door',
      configIds: ['azure', 'azure-front-door-pqc', 'azure-frontdoor-appgw-pqc'],
      match: (h) => Boolean(h['x-azure-ref'] || h['x-msedge-ref'])
    },
    {
      label: 'Google Cloud Load Balancing',
      configIds: ['gcp', 'gcp-cloud-lb-pqc'],
      match: (h) =>
        /^gfe|\bgws\b|google frontend/i.test(h.server || '') ||
        /1\.1\s+google/i.test(h.via || '')
    },
    {
      label: 'Kong API Gateway',
      configIds: ['kong-gateway', 'nginx'],
      match: (h) => /\bkong\b/i.test(h.server || '') || Boolean(h['x-kong-proxy-latency'])
    },
    {
      label: 'Apache APISIX',
      configIds: ['apisix-tls-pqc', 'nginx'],
      match: (h) => /\bapisix\b/i.test(h.server || '')
    },
    {
      label: 'NGINX',
      configIds: ['nginx'],
      match: (h) => /\bnginx\b|openresty/i.test(h.server || '')
    },
    {
      label: 'Apache Tomcat',
      configIds: ['apache-tomcat-pqc'],
      match: (h) => /apache-coyote|tomcat/i.test(h.server || '')
    },
    {
      label: 'Apache (mod_ssl)',
      configIds: ['apache'],
      match: (h) => /\bapache\b/i.test(h.server || '')
    },
    {
      label: 'Caddy',
      configIds: ['caddy'],
      match: (h) => /\bcaddy\b/i.test(h.server || '')
    },
    {
      label: 'Envoy / Istio',
      configIds: ['envoy', 'k8s-envoy-gateway'],
      match: (h) => /\benvoy\b|istio-envoy/i.test(h.server || '')
    },
    {
      label: 'HAProxy',
      configIds: ['haproxy'],
      match: (h) => /\bhaproxy\b/i.test(h.server || '')
    },
    {
      label: 'Traefik',
      configIds: ['traefik', 'traefik-v35-k8s-pqc'],
      match: (h) => /\btraefik\b/i.test(h.server || '')
    },
    {
      label: 'Microsoft IIS / Kestrel',
      configIds: ['windows-schannel', 'dotnet-yarp-kestrel-pqc'],
      match: (h) => /microsoft-iis|kestrel/i.test(h.server || '')
    },
    {
      label: 'Varnish / Hitch',
      configIds: ['varnish-hitch-pqc'],
      match: (h) =>
        Boolean(h['x-varnish']) ||
        /varnish/i.test(h.via || '') ||
        /\bvarnish\b/i.test(h.server || '')
    },
    {
      label: 'OpenLiteSpeed / LiteSpeed',
      configIds: ['openlitespeed-pqc'],
      match: (h) => /litespeed/i.test(h.server || '')
    },
    {
      label: 'Lighttpd',
      configIds: ['lighttpd-tls-pqc'],
      match: (h) => /\blighttpd\b/i.test(h.server || '')
    },
    {
      label: 'NetScaler ADC',
      configIds: ['netscaler-pqc'],
      match: (h) => /netscaler|ns-cache/i.test(h.server || '') || /netscaler|ns-cache/i.test(h.via || '')
    },
    {
      label: 'F5 BIG-IP',
      configIds: ['f5-bigip-pqc'],
      match: (h) => /bigip|big-ip/i.test(h.server || '')
    }
  ];

  function resolveByIds(ids, items) {
    if (!Array.isArray(items) || !items.length) return [];
    const byId = new Map();
    for (const item of items) {
      if (item && typeof item.id === 'string' && !byId.has(item.id)) {
        byId.set(item.id, item);
      }
    }
    const out = [];
    const seen = new Set();
    for (const id of ids) {
      if (seen.has(id)) continue;
      const found = byId.get(id);
      if (found) {
        seen.add(id);
        out.push(found);
      }
    }
    return out;
  }

  function getRelatedConfigs(vendor, configs) {
    if (!vendor || typeof vendor.id !== 'string' || !Array.isArray(configs)) return [];
    const mapped = VENDOR_TO_CONFIGS[vendor.id] || [];
    const ids = mapped.includes(vendor.id) ? mapped : [...mapped, vendor.id];
    return resolveByIds(ids, configs);
  }

  function getRelatedVendors(cfg, vendors) {
    if (!cfg || typeof cfg.id !== 'string' || !Array.isArray(vendors)) return [];
    const mapped = CONFIG_TO_VENDORS[cfg.id] || [];
    const ids = mapped.includes(cfg.id) ? mapped : [...mapped, cfg.id];
    return resolveByIds(ids, vendors);
  }

  function getRelatedVendor(cfg, vendors) {
    return getRelatedVendors(cfg, vendors)[0] || null;
  }

  function isLiveTls443Verify(verifyCmd) {
    if (typeof verifyCmd !== 'string' || !verifyCmd.trim()) return false;
    return /\bopenssl\s+s_client\b/.test(verifyCmd) && /-connect\s+[^\s]+:443(?:\s|$)/.test(verifyCmd);
  }

  function normalizeHeaders(headers) {
    const out = Object.create(null);
    if (!headers || typeof headers !== 'object') return out;
    for (const [k, v] of Object.entries(headers)) {
      if (v == null) continue;
      out[String(k).toLowerCase()] = String(v);
    }
    return out;
  }

  function detectStackConfigs(headers, configs) {
    const h = normalizeHeaders(headers);
    for (const rule of STACK_RULES) {
      if (rule.match(h)) {
        return {
          detectedLabel: rule.label,
          fallback: false,
          configs: resolveByIds(rule.configIds, configs)
        };
      }
    }
    return {
      detectedLabel: '',
      fallback: true,
      configs: resolveByIds(FALLBACK_CONFIG_IDS, configs)
    };
  }

  return {
    VENDOR_TO_CONFIGS,
    CONFIG_TO_VENDORS,
    STACK_RULES,
    FALLBACK_CONFIG_IDS,
    getRelatedConfigs,
    getRelatedVendors,
    getRelatedVendor,
    isLiveTls443Verify,
    detectStackConfigs
  };
});
