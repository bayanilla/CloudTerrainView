// Cloud providers' published IP range lists, read into one shape.
//
// Each provider publishes its own file:
//   AWS           ip-ranges.json            (prefixes / ipv6_prefixes)
//   Azure         ServiceTags_Public_*.json (values[].properties.addressPrefixes)
//   Azure Gov     ServiceTags_AzureGovernment_*.json (same shape)
//   Google Cloud  cloud.json                (prefixes[].ipv4Prefix / ipv6Prefix)
//
// All of them become a "range list":
//   { cloud, provider, published, source, prefixes: [{ prefix, region, borderGroup, services }] }
// where cloud is the label shown in the page (AWS, Azure, Azure Government,
// Google Cloud), provider is aws, azure or gcp, and services is an array.
// The bundled data (data/ranges.js) holds the same lists in a compact form
// (see compact / expand), written by scripts/update-ranges.js.
//
// Interface:
//   PROVIDERS, GROUPS
//   parseAws(json), parseAzure(json, fileName?), parseGcp(json) -> range list
//   detect(json, fileName?)  -> range list from whichever provider's file it is
//   groupOf(provider, region) -> one of the GROUPS ids
//   regionName(provider, region) -> a readable name, or ''
//   compact(list) / expand(compactList)
(function (root) {
  'use strict';

  const PROVIDERS = [
    { id: 'aws', label: 'AWS' },
    { id: 'azure', label: 'Azure' },
    { id: 'gcp', label: 'Google Cloud' },
  ];

  // Where a region is. Order sets display order.
  const GROUPS = [
    { id: 'us', label: 'US' },
    { id: 'usgov', label: 'US Government' },
    { id: 'americas', label: 'Canada & Latin America' },
    { id: 'europe', label: 'Europe' },
    { id: 'apac', label: 'Asia Pacific' },
    { id: 'mea', label: 'Middle East & Africa' },
    { id: 'global', label: 'Global' },
  ];

  // ---- Regions --------------------------------------------------------

  // AWS: us-gov-west-1, us-east-1, eu-west-1, eusc-de-east-1, ap-..., GLOBAL.
  function awsGroup(r) {
    if (/^us-gov-/.test(r)) return 'usgov';
    if (/^us-/.test(r)) return 'us';
    if (/^(ca|mx|sa)-/.test(r)) return 'americas';
    if (/^eu/.test(r)) return 'europe';
    if (/^(ap|cn)-/.test(r)) return 'apac';
    if (/^(me|af|il)-/.test(r)) return 'mea';
    return 'global';
  }

  // Azure: eastus, westus3, centraluseuap, usgovvirginia, usdodeast,
  // westeurope, uksouth, japaneast, uaenorth, brazilsouth, ...
  function azureGroup(r) {
    if (/^(usgov|usdod|usnat|ussec)/.test(r)) return 'usgov';
    if (/^(brazil|canada|mexico|chile)/.test(r)) return 'americas';
    if (/europe|uk|france|germany|switzerland|norway|sweden|poland|italy|spain|austria|belgium|denmark|finland|greece/.test(r)) return 'europe';
    if (/asia|australia|japan|korea|india|newzealand|indonesia|malaysia|taiwan/.test(r)) return 'apac';
    if (/^(uae|qatar|israel|southafrica|saudi|kuwait)/.test(r)) return 'mea';
    // eastus, westus3, southeastus5, centraluseuap, eastusstg, usstagee
    if (/us\d*(euap|stg|slv)?$|^usstage/.test(r)) return 'us';
    return 'global';
  }

  // Google Cloud: us-east4, northamerica-northeast1, europe-west2,
  // asia-south1, australia-southeast1, me-west1, africa-south1, global.
  function gcpGroup(r) {
    if (/^us-/.test(r)) return 'us';
    if (/^(northamerica|southamerica)-/.test(r)) return 'americas';
    if (/^europe-/.test(r)) return 'europe';
    if (/^(asia|australia)-/.test(r)) return 'apac';
    if (/^(me|africa)-/.test(r)) return 'mea';
    return 'global';
  }

  function groupOf(provider, region) {
    const r = String(region || '').toLowerCase();
    if (provider === 'aws') return awsGroup(r);
    if (provider === 'azure') return azureGroup(r);
    if (provider === 'gcp') return gcpGroup(r);
    return 'global';
  }

  const AWS_NAMES = {
    'us-east-1': 'US East (N. Virginia)',
    'us-east-2': 'US East (Ohio)',
    'us-west-1': 'US West (N. California)',
    'us-west-2': 'US West (Oregon)',
    'us-gov-east-1': 'GovCloud (US-East)',
    'us-gov-west-1': 'GovCloud (US-West)',
    'ca-central-1': 'Canada (Central)',
    'ca-west-1': 'Canada West (Calgary)',
    'mx-central-1': 'Mexico (Central)',
    'sa-east-1': 'South America (São Paulo)',
    'eu-west-1': 'Europe (Ireland)',
    'eu-west-2': 'Europe (London)',
    'eu-west-3': 'Europe (Paris)',
    'eu-central-1': 'Europe (Frankfurt)',
    'eu-central-2': 'Europe (Zurich)',
    'eu-north-1': 'Europe (Stockholm)',
    'eu-south-1': 'Europe (Milan)',
    'eu-south-2': 'Europe (Spain)',
    'ap-east-1': 'Asia Pacific (Hong Kong)',
    'ap-south-1': 'Asia Pacific (Mumbai)',
    'ap-south-2': 'Asia Pacific (Hyderabad)',
    'ap-northeast-1': 'Asia Pacific (Tokyo)',
    'ap-northeast-2': 'Asia Pacific (Seoul)',
    'ap-northeast-3': 'Asia Pacific (Osaka)',
    'ap-southeast-1': 'Asia Pacific (Singapore)',
    'ap-southeast-2': 'Asia Pacific (Sydney)',
    'ap-southeast-3': 'Asia Pacific (Jakarta)',
    'ap-southeast-4': 'Asia Pacific (Melbourne)',
    'ap-southeast-5': 'Asia Pacific (Malaysia)',
    'ap-southeast-7': 'Asia Pacific (Thailand)',
    'cn-north-1': 'China (Beijing)',
    'cn-northwest-1': 'China (Ningxia)',
    'me-south-1': 'Middle East (Bahrain)',
    'me-central-1': 'Middle East (UAE)',
    'il-central-1': 'Israel (Tel Aviv)',
    'af-south-1': 'Africa (Cape Town)',
    GLOBAL: 'Global',
  };

  function regionName(provider, region) {
    if (provider === 'aws') return AWS_NAMES[region] || '';
    return '';
  }

  // ---- Parsers --------------------------------------------------------

  // Prefixes listed once per service are merged into one entry per
  // (prefix, region, border group) that carries every service name.
  function merger() {
    const byKey = new Map();
    return {
      add(prefix, region, borderGroup, service) {
        if (!prefix || typeof prefix !== 'string') return;
        const key = prefix + '|' + region + '|' + borderGroup;
        let e = byKey.get(key);
        if (!e) byKey.set(key, (e = { prefix, region, borderGroup, services: new Set() }));
        if (service) e.services.add(service);
      },
      done(umbrella) {
        return [...byKey.values()].map((e) => ({ ...e, services: describeServices(e.services, umbrella) }));
      },
    };
  }

  // The umbrella tag every prefix belongs to (AMAZON, AzureCloud) is listed
  // only when it is the sole service, so specific ones like EC2 stand out.
  function describeServices(set, umbrella) {
    const list = [...set].sort();
    const specific = list.filter((s) => s !== umbrella);
    return specific.length ? specific : list;
  }

  // "2026-12-16-12-00-00" -> "2026-12-16 12:00 UTC"
  function awsDate(text) {
    const m = /^(\d{4}-\d{2}-\d{2})-(\d{2})-(\d{2})/.exec(text || '');
    return m ? `${m[1]} ${m[2]}:${m[3]} UTC` : String(text || '');
  }

  function parseAws(json) {
    if (!json || !Array.isArray(json.prefixes) || !json.prefixes.some((p) => p && 'ip_prefix' in p)) {
      throw new Error('This does not look like AWS ip-ranges.json (no "prefixes" list).');
    }
    const m = merger();
    for (const p of json.prefixes) m.add(p.ip_prefix, p.region || '', p.network_border_group || p.region || '', p.service);
    for (const p of Array.isArray(json.ipv6_prefixes) ? json.ipv6_prefixes : []) {
      m.add(p.ipv6_prefix, p.region || '', p.network_border_group || p.region || '', p.service);
    }
    return {
      cloud: 'AWS', provider: 'aws', published: awsDate(json.createDate), source: 'ip-ranges.json', prefixes: m.done('AMAZON'),
    };
  }

  // Azure service tags. Regional tags (AzureCloud.eastus, Storage.EastUS)
  // give a prefix its region; every tag naming the exact prefix adds its
  // service. Prefixes that only appear in global tags get region "global".
  function parseAzure(json, fileName) {
    if (!json || !Array.isArray(json.values)) {
      throw new Error('This does not look like an Azure service tags file (no "values" list).');
    }
    const regions = new Map(); // prefix -> Set(region)
    const services = new Map(); // prefix -> Set(service)
    for (const v of json.values) {
      const props = (v && v.properties) || {};
      const list = Array.isArray(props.addressPrefixes) ? props.addressPrefixes : [];
      const service = props.systemService || String(v.name || '').split('.')[0];
      const region = String(props.region || '').toLowerCase();
      for (const prefix of list) {
        if (typeof prefix !== 'string') continue;
        if (!services.has(prefix)) services.set(prefix, new Set());
        if (service) services.get(prefix).add(service);
        if (region) {
          if (!regions.has(prefix)) regions.set(prefix, new Set());
          regions.get(prefix).add(region);
        }
      }
    }
    const m = merger();
    for (const [prefix, svc] of services) {
      for (const region of regions.get(prefix) || ['global']) {
        for (const s of svc.size ? svc : ['']) m.add(prefix, region, region, s);
      }
    }
    const gov = /government/i.test(String(json.cloud || '')) || /government/i.test(fileName || '');
    const date = /(\d{4})(\d{2})(\d{2})\.json$/.exec(fileName || '');
    return {
      cloud: gov ? 'Azure Government' : 'Azure',
      provider: 'azure',
      published: date ? `${date[1]}-${date[2]}-${date[3]}` : (json.changeNumber ? `change ${json.changeNumber}` : ''),
      source: fileName || 'Azure service tags',
      prefixes: m.done('AzureCloud'),
    };
  }

  function parseGcp(json) {
    if (!json || !Array.isArray(json.prefixes) || !json.prefixes.some((p) => p && ('ipv4Prefix' in p || 'ipv6Prefix' in p))) {
      throw new Error('This does not look like Google Cloud cloud.json (no ipv4Prefix entries).');
    }
    const m = merger();
    for (const p of json.prefixes) m.add(p.ipv4Prefix || p.ipv6Prefix, p.scope || '', p.scope || '', p.service || 'Google Cloud');
    const t = /^(\d{4}-\d{2}-\d{2})T(\d{2}:\d{2})/.exec(json.creationTime || '');
    return {
      cloud: 'Google Cloud', provider: 'gcp', published: t ? `${t[1]} ${t[2]} UTC` : String(json.creationTime || ''),
      source: 'cloud.json', prefixes: m.done(''),
    };
  }

  // Whichever provider's file this is.
  function detect(json, fileName) {
    if (json && Array.isArray(json.values)) return parseAzure(json, fileName);
    if (json && Array.isArray(json.prefixes) && json.prefixes.some((p) => p && ('ipv4Prefix' in p || 'ipv6Prefix' in p))) return parseGcp(json);
    if (json && Array.isArray(json.prefixes)) return parseAws(json);
    throw new Error('Not a range list from AWS (ip-ranges.json), Azure (service tags) or Google Cloud (cloud.json).');
  }

  // ---- Compact form (bundled data) ------------------------------------
  // { cloud, provider, published, source, regions: [...], services: [...],
  //   prefixes: [[prefix, regionIndex, servicesIndex, borderGroupIndex?]] }
  // where services entries are comma-joined lists and the border group is
  // left out when it equals the region.

  function compact(list) {
    const regions = [];
    const regionIx = new Map();
    const services = [];
    const serviceIx = new Map();
    const ix = (map, arr, value) => {
      if (!map.has(value)) { map.set(value, arr.length); arr.push(value); }
      return map.get(value);
    };
    const prefixes = list.prefixes.map((p) => {
      const row = [p.prefix, ix(regionIx, regions, p.region), ix(serviceIx, services, p.services.join(','))];
      if (p.borderGroup && p.borderGroup !== p.region) row.push(ix(regionIx, regions, p.borderGroup));
      return row;
    });
    return { cloud: list.cloud, provider: list.provider, published: list.published, source: list.source, regions, services, prefixes };
  }

  function expand(c) {
    return {
      cloud: c.cloud,
      provider: c.provider,
      published: c.published,
      source: c.source,
      prefixes: c.prefixes.map(([prefix, r, s, b]) => ({
        prefix,
        region: c.regions[r],
        borderGroup: b === undefined ? c.regions[r] : c.regions[b],
        services: c.services[s] ? c.services[s].split(',') : [],
      })),
    };
  }

  const api = { PROVIDERS, GROUPS, parseAws, parseAzure, parseGcp, detect, groupOf, regionName, compact, expand };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  else (root.CTV = root.CTV || {}).providers = api;
})(this);
