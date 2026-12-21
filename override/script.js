// Clash Verge Rev / Mihomo Party Global Extension Script (Anti-Leak Edition)
// Preserves your remote subscription's auto-update & traffic quota bar while replacing
// DNS, Sniffer, Proxy Groups, Rule Providers, and Rules with an anti-leak architecture.
//
// Highlights:
//   - redir-host + sniffer + IP-based overseas DoH (zero FakeIP 198.18.x.x Chrome LNA issues & zero DNS leak)
//   - WebRTC/STUN UDP ports routed through proxy by default (never DIRECT)
//   - Blocks domestic HTTPDNS leaks
//   - Filters out fake subscription info/expiry nodes & avoids "TW入口" mis-matching Taiwan
//   - Region groups use `select` so high-multiplier (e.g. 5x/10x IEPL) nodes aren't silently auto-selected
//   - Unifies Google, AI, and YouTube onto the same region exit by default (US)

const INFO_NODE_RE = /剩余|流量|到期|过期|重置|官网|导航|防丢失|修复|更新|套餐|网址|群|通知|维护|测速|说明|邀请|traffic|expire|reset|website|info|notice/i;
const HIGH_MULT_RE = /([3-9]|1\d)\s*倍|高倍|专线|IEPL|IPLC/i;

const REGIONS = [
  {
    name: '🇺🇸 美国节点',
    match: /🇺🇸|美国|洛杉矶|硅谷|圣何塞|西雅图|纽约|芝加哥|凤凰城|达拉斯|沪美|\bUS\b|\bUSA\b|United States|America/i,
  },
  {
    name: '🇯🇵 日本节点',
    match: /🇯🇵|日本|东京|大阪|\bJP\b|Japan|Tokyo|Osaka/i,
  },
  {
    name: '🇸🇬 新加坡节点',
    match: /🇸🇬|新加坡|狮城|\bSG\b|Singapore/i,
  },
  {
    name: '🇹🇼 台湾节点',
    // Strip "TW入口"/"TW中转" before matching so non-Taiwan nodes routed via TW entry aren't misclassified
    match: /🇹🇼|台湾|台灣|台北|台中|新北|彰化|Taiwan|Taipei|\bTW\b|\bTWN\b/i,
    normalize: (name) => name.replace(/TW\s*(入口|中转|落地)/gi, ''),
  },
  {
    name: '🇭🇰 香港节点',
    match: /🇭🇰|香港|深港|沪港|京港|广港|\bHK\b|Hong\s*Kong/i,
  },
];

function main(config) {
  const allProxies = Array.isArray(config.proxies) ? config.proxies : [];
  const validNames = allProxies
    .map((p) => p && p.name)
    .filter((name) => typeof name === 'string' && name.trim() !== '' && !INFO_NODE_RE.test(name));

  // If the profile has no inline proxies (e.g. proxy-providers only), do not break it
  if (validNames.length === 0) {
    return config;
  }

  // Classify each node into at most one primary region
  const regionBuckets = {};
  for (const r of REGIONS) regionBuckets[r.name] = [];
  const otherNodes = [];

  for (const name of validNames) {
    let matched = false;
    for (const r of REGIONS) {
      const target = r.normalize ? r.normalize(name) : name;
      if (r.match.test(target)) {
        regionBuckets[r.name].push(name);
        matched = true;
        break;
      }
    }
    if (!matched) otherNodes.push(name);
  }

  // Low-multiplier pool for optional auto-select (fallback to all valid nodes if none labeled)
  const lowMultNodes = validNames.filter((n) => !HIGH_MULT_RE.test(n));
  const autoPool = lowMultNodes.length > 0 ? lowMultNodes : validNames;

  // Build available region groups (skip empty ones gracefully)
  const availableRegions = [];
  const regionGroups = [];
  for (const r of REGIONS) {
    if (regionBuckets[r.name].length > 0) {
      availableRegions.push(r.name);
      regionGroups.push({
        name: r.name,
        type: 'select',
        proxies: regionBuckets[r.name],
      });
    }
  }
  if (otherNodes.length > 0) {
    availableRegions.push('🌐 其他节点');
    regionGroups.push({
      name: '🌐 其他节点',
      type: 'select',
      proxies: otherNodes,
    });
  }

  const pickPreferred = (preferredList, fallback) => {
    const out = [];
    for (const p of preferredList) {
      if ((availableRegions.includes(p) || p === '🚀 节点选择' || p === '⚡ 低倍率自动' || p === 'DIRECT' || p === 'REJECT') && !out.includes(p)) {
        out.push(p);
      }
    }
    return out.length > 0 ? out : fallback;
  };

  const defaultAiGoogleOrder = pickPreferred(
    ['🇺🇸 美国节点', '🚀 节点选择', '🇯🇵 日本节点', '🇸🇬 新加坡节点', '🇹🇼 台湾节点', '🇭🇰 香港节点'],
    ['🚀 节点选择']
  );

  // Core runtime options
  config.ipv6 = false;
  config['unified-delay'] = true;
  config['tcp-concurrent'] = true;
  config['find-process-mode'] = 'strict';
  config.profile = Object.assign({}, config.profile, {
    'store-selected': true,
    'store-fake-ip': true,
  });

  // Ensure TUN preserves local RFC1918 LAN routing while hijacking both UDP & TCP port 53
  if (config.tun) {
    config.tun['dns-hijack'] = ['any:53', 'tcp://any:53'];
    if (!config.tun['route-exclude-address']) {
      config.tun['route-exclude-address'] = [
        '10.0.0.0/8',
        '100.64.0.0/10',
        '127.0.0.0/8',
        '169.254.0.0/16',
        '172.16.0.0/12',
        '192.168.0.0/16',
        '224.0.0.0/4',
      ];
    }
  }

  // Sniffer (essential for redir-host domain matching & CDN re-resolution)
  config.sniffer = {
    enable: true,
    'force-dns-mapping': true,
    'parse-pure-ip': true,
    'override-destination': true,
    sniff: {
      HTTP: { ports: [80, '8080-8880'], 'override-destination': true },
      TLS: { ports: [443, 8443] },
      QUIC: { ports: [443, 8443] },
    },
    'skip-domain': ['Mijia Cloud', '+.push.apple.com'],
  };

  config.hosts = Object.assign({}, config.hosts, {
    localhost: '127.0.0.1',
    'localhost.weixin.qq.com': '127.0.0.1',
  });

  // Anti-leak DNS (redir-host + IP-based overseas DoH + Google .cn pinned to overseas DoH)
  const overseasDoh = ['https://1.1.1.1/dns-query', 'https://8.8.8.8/dns-query'];
  const domesticDohDirect = [
    'https://223.5.5.5/dns-query#DIRECT',
    'https://1.12.12.12/dns-query#DIRECT',
  ];

  config.dns = {
    enable: true,
    ipv6: false,
    'enhanced-mode': 'redir-host',
    'respect-rules': true,
    'use-hosts': true,
    'use-system-hosts': true,
    'default-nameserver': ['223.5.5.5', '119.29.29.29', 'system'],
    'proxy-server-nameserver': [
      'https://223.5.5.5/dns-query',
      'https://1.12.12.12/dns-query',
      'system',
    ],
    'direct-nameserver': [
      'https://223.5.5.5/dns-query',
      'https://1.12.12.12/dns-query',
    ],
    nameserver: overseasDoh,
    'nameserver-policy': {
      'geosite:private': ['system'],
      '+.google.com': overseasDoh,
      '+.google.cn': overseasDoh,
      '+.googleapis.com': overseasDoh,
      '+.googleapis.cn': overseasDoh,
      '+.gstatic.com': overseasDoh,
      '+.gstatic.cn': overseasDoh,
      '+.gvt1.com': overseasDoh,
      '+.gvt2.com': overseasDoh,
      '+.youtube.com': overseasDoh,
      'whoami.akamai.net': overseasDoh,
      'rule-set:cn-domain': domesticDohDirect,
    },
  };

  // Proxy Groups
  config['proxy-groups'] = [
    {
      name: '🚀 节点选择',
      type: 'select',
      proxies: [...availableRegions, '⚡ 低倍率自动', 'DIRECT'],
    },
    {
      name: '⚡ 低倍率自动',
      type: 'url-test',
      proxies: autoPool,
      url: 'https://www.gstatic.com/generate_204',
      interval: 600,
      tolerance: 50,
      timeout: 5000,
    },
    ...regionGroups,
    { name: '🧱 DNS 防泄露', type: 'select', proxies: ['REJECT', '🚀 节点选择', 'DIRECT'] },
    { name: '🛡️ WebRTC', type: 'select', proxies: ['🚀 节点选择', 'REJECT', 'DIRECT'] },
    { name: '🔍 谷歌服务', type: 'select', proxies: defaultAiGoogleOrder },
    { name: '🤖 AI 服务', type: 'select', proxies: pickPreferred(['🇺🇸 美国节点', '🚀 节点选择', '🇯🇵 日本节点', '🇸🇬 新加坡节点', '🇹🇼 台湾节点'], ['🚀 节点选择']) },
    { name: '📹 油管视频', type: 'select', proxies: defaultAiGoogleOrder },
    { name: '🐱 开发与代码', type: 'select', proxies: pickPreferred(['🚀 节点选择', '🇺🇸 美国节点', '🇯🇵 日本节点', '🇭🇰 香港节点', 'DIRECT'], ['🚀 节点选择', 'DIRECT']) },
    { name: '📲 电报消息', type: 'select', proxies: pickPreferred(['🚀 节点选择', '🇸🇬 新加坡节点', '🇺🇸 美国节点', '🇭🇰 香港节点'], ['🚀 节点选择']) },
    { name: 'Ⓜ️ 微软服务', type: 'select', proxies: pickPreferred(['🚀 节点选择', 'DIRECT', '🇺🇸 美国节点'], ['🚀 节点选择', 'DIRECT']) },
    { name: '🍏 苹果服务', type: 'select', proxies: ['DIRECT', '🚀 节点选择'] },
    { name: '🔒 国内服务', type: 'select', proxies: ['DIRECT', '🚀 节点选择'] },
    { name: '🐟 漏网之鱼', type: 'select', proxies: ['🚀 节点选择', 'DIRECT'] },
  ];

  // Official MetaCubeX binary .mrs Rule Providers
  const mrsBase = 'https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo';
  const mrsDomain = (name, sub) => ({
    type: 'http',
    behavior: 'domain',
    format: 'mrs',
    interval: 86400,
    url: `${mrsBase}/geosite/${sub}.mrs`,
    path: `./rules/${name}.mrs`,
  });
  const mrsIp = (name, sub) => ({
    type: 'http',
    behavior: 'ipcidr',
    format: 'mrs',
    interval: 86400,
    url: `${mrsBase}/geoip/${sub}.mrs`,
    path: `./rules/${name}.mrs`,
  });

  config['rule-providers'] = {
    'private-domain': mrsDomain('private-domain', 'private'),
    'private-ip': mrsIp('private-ip', 'private'),
    'httpdns-cn': mrsDomain('httpdns-cn', 'category-httpdns-cn'),
    'ai-domain': mrsDomain('ai-domain', 'category-ai-!cn'),
    'google-domain': mrsDomain('google-domain', 'google'),
    'google-ip': mrsIp('google-ip', 'google'),
    'youtube-domain': mrsDomain('youtube-domain', 'youtube'),
    'github-domain': mrsDomain('github-domain', 'github'),
    'telegram-domain': mrsDomain('telegram-domain', 'telegram'),
    'telegram-ip': mrsIp('telegram-ip', 'telegram'),
    'microsoft-domain': mrsDomain('microsoft-domain', 'microsoft'),
    'apple-domain': mrsDomain('apple-domain', 'apple'),
    'geolocation-not-cn': mrsDomain('geolocation-not-cn', 'geolocation-!cn'),
    'cn-domain': mrsDomain('cn-domain', 'cn'),
    'cn-ip': mrsIp('cn-ip', 'cn'),
  };

  // Rules (strict anti-leak ordering)
  config.rules = [
    'IP-CIDR,1.1.1.1/32,🚀 节点选择,no-resolve',
    'IP-CIDR,8.8.8.8/32,🚀 节点选择,no-resolve',
    'RULE-SET,private-domain,DIRECT',
    'RULE-SET,private-ip,DIRECT,no-resolve',
    'RULE-SET,httpdns-cn,🧱 DNS 防泄露',
    'AND,((NETWORK,UDP),(DST-PORT,3478)),🛡️ WebRTC',
    'AND,((NETWORK,UDP),(DST-PORT,5349)),🛡️ WebRTC',
    'AND,((NETWORK,UDP),(DST-PORT,19302-19309)),🛡️ WebRTC',
    'DOMAIN-SUFFIX,google.cn,🔍 谷歌服务',
    'DOMAIN-SUFFIX,googleapis.cn,🔍 谷歌服务',
    'DOMAIN-SUFFIX,gstatic.cn,🔍 谷歌服务',
    'DOMAIN,dl.google.com,🔍 谷歌服务',
    'DOMAIN,mtalk.google.com,🔍 谷歌服务',
    'RULE-SET,ai-domain,🤖 AI 服务',
    'RULE-SET,youtube-domain,📹 油管视频',
    'RULE-SET,google-domain,🔍 谷歌服务',
    'RULE-SET,google-ip,🔍 谷歌服务,no-resolve',
    'RULE-SET,github-domain,🐱 开发与代码',
    'RULE-SET,telegram-domain,📲 电报消息',
    'RULE-SET,telegram-ip,📲 电报消息,no-resolve',
    'RULE-SET,microsoft-domain,Ⓜ️ 微软服务',
    'RULE-SET,apple-domain,🍏 苹果服务',
    'RULE-SET,geolocation-not-cn,🚀 节点选择',
    'RULE-SET,cn-domain,🔒 国内服务',
    'RULE-SET,cn-ip,🔒 国内服务',
    'MATCH,🐟 漏网之鱼',
  ];

  return config;
}
