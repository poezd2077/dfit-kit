"""Небольшие запросы к открытым API. Без обхода капч и открытия сайта цели."""
import json
import re
import urllib.parse
import httpx
from osint_toolkit.core.models import TargetType, Confidence
from osint_toolkit.modules.base import BaseModule, ModuleOutput, Availability

class PublicSourcesModule(BaseModule):
    name = 'public.apis'
    title = 'Открытые API: DNS, веб-архив, Wikipedia, GitHub'
    target_types = frozenset({TargetType.DOMAIN, TargetType.EMAIL, TargetType.NAME, TargetType.USERNAME})
    timeout = 30
    limitations = ('Ограниченная выборка открытых источников. Совпадение имени или ника не подтверждает личность.',)
    endpoints = {'dns': 'https://dns.google/resolve', 'archive': 'https://archive.org/wayback/available',
                 'wiki': 'https://ru.wikipedia.org/w/api.php', 'github': 'https://api.github.com/users/'}
    client_factory = httpx.AsyncClient

    def availability(self, settings):
        return Availability(True)

    def applicability(self, target, settings):
        return None if target.type in self.target_types else 'Для этого типа нет поддерживаемого открытого API'

    async def get_json(self, client, endpoint, params=None):
        # Размер ограничен до разбора JSON; переадресации не выполняются.
        async with client.stream('GET', endpoint, params=params) as response:
            if response.status_code == 404:
                return None
            if response.status_code != 200:
                raise ValueError('HTTP %d: источник недоступен, ограничен или требует проверки' % response.status_code)
            raw = bytearray()
            async for chunk in response.aiter_bytes():
                raw.extend(chunk)
                if len(raw) > 256 * 1024:
                    raise ValueError('Ответ источника слишком большой')
            result = json.loads(raw)
            if not isinstance(result, dict):
                raise ValueError('Неверный формат ответа источника')
            return result

    async def run(self, target, ctx):
        out = ModuleOutput()
        if not ctx.net.enabled:
            out.limitations.append('Сетевой доступ отключён')
            return out
        value = target.normalized
        async with self.client_factory(timeout=httpx.Timeout(8, connect=4), follow_redirects=False,
                                       trust_env=False, headers={'User-Agent':'tip-osint/0.1', 'Accept':'application/json'}) as client:
            async def fetch(source, endpoint, params=None):
                try:
                    return await self.get_json(client, endpoint, params)
                except (httpx.HTTPError, ValueError):
                    out.errors.append(source + ': запрос не выполнен или ответ отклонён; результат не считается отсутствием сведений')
                    return None
            if target.type in (TargetType.DOMAIN, TargetType.EMAIL):
                domain = value.rsplit('@', 1)[-1]
                if len(domain)>253 or not re.fullmatch(r'[A-Za-z0-9.-]+', domain):
                    out.errors.append('Некорректный домен для открытого API')
                    return out
                record_type = 'MX' if target.type == TargetType.EMAIL else 'A'
                params = {'name':domain, 'type':record_type}
                result = await fetch('DNS Google', self.endpoints['dns'], params)
                if result is not None:
                    answers = [{'type':a.get('type'), 'data':str(a.get('data',''))[:400]} for a in result.get('Answer',[])[:10] if isinstance(a,dict)]
                    out.findings.append(self.finding(target, 'dns.public', {'domain':domain,'status':result.get('Status'),'records':answers}, Confidence.CONFIRMED,
                        'Google Public DNS', self.endpoints['dns']+'?'+urllib.parse.urlencode(params), 'Ответ публичного DNS; не доказательство мошенничества'))
                if target.type == TargetType.DOMAIN:
                    result = await fetch('Wayback',self.endpoints['archive'],{'url':domain})
                    snapshot = (result or {}).get('archived_snapshots',{}).get('closest',{})
                    url = snapshot.get('url','')
                    parsed = urllib.parse.urlsplit(url)
                    if snapshot.get('available') is True and parsed.hostname=='web.archive.org' and parsed.scheme in ('http','https'):
                        out.findings.append(self.finding(target,'archive.public',{'timestamp':snapshot.get('timestamp'),'url':url},Confidence.CONFIRMED,
                            'Internet Archive',url,'Сохранённый снимок; сайт цели не открывался'))
            elif target.type == TargetType.NAME:
                result = await fetch('Wikipedia',self.endpoints['wiki'],{'action':'query','list':'search','srsearch':value,'srlimit':3,'format':'json'})
                for item in (result or {}).get('query',{}).get('search',[])[:3]:
                    if not isinstance(item,dict) or not isinstance(item.get('pageid'),int):
                        continue
                    snippet = re.sub(r'<[^>]+>','',str(item.get('snippet','')))[:500]
                    out.findings.append(self.finding(target,'mention.name',{'title':str(item.get('title',''))[:200],'snippet':snippet},Confidence.UNVERIFIED,
                        'Wikipedia','https://ru.wikipedia.org/?curid='+str(item['pageid']),'Поисковое совпадение имени; возможен однофамилец'))
            elif target.type == TargetType.USERNAME:
                if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9-]{0,38}',value):
                    out.limitations.append('Ник не подходит для GitHub')
                    return out
                result = await fetch('GitHub',self.endpoints['github']+urllib.parse.quote(value,safe=''))
                if result and str(result.get('login','')).casefold()==value.casefold():
                    out.findings.append(self.finding(target,'profile.public',{'username':result['login'],'name':str(result.get('name') or '')[:200],'bio':str(result.get('bio') or '')[:400],'public_repos':result.get('public_repos',0)},Confidence.UNVERIFIED,
                        'GitHub','https://github.com/'+urllib.parse.quote(result['login'],safe=''),'Публичный профиль с совпавшим ником; личность не установлена'))
        return out

async def source_diagnostics(searxng_url=None):
    """Только фиксированные проверки доступности; индикаторы не передаются."""
    import asyncio
    import time
    endpoints = [('dns', 'https://dns.google/'), ('github', 'https://api.github.com/rate_limit'),
                 ('archive', 'https://archive.org/')]
    if searxng_url:
        endpoints.append(('searxng', str(searxng_url).rstrip('/')+'/healthz'))
    semaphore = asyncio.Semaphore(2)
    async with httpx.AsyncClient(timeout=httpx.Timeout(4,connect=2),follow_redirects=False,trust_env=False,
                                 headers={'User-Agent':'tip-osint/0.1'}) as client:
        async def check(name,url):
            async with semaphore:
                start=time.monotonic()
                try:
                    async with client.stream('GET',url) as response:
                        status=response.status_code
                    return {'source':name,'status':status,'reachable':True,'ok':200<=status<300,'duration_ms':round((time.monotonic()-start)*1000)}
                except httpx.HTTPError:
                    return {'source':name,'status':None,'reachable':False,'ok':False,'error':'dns_or_connection_or_timeout','duration_ms':round((time.monotonic()-start)*1000)}
        return await asyncio.gather(*(check(name,url) for name,url in endpoints))
