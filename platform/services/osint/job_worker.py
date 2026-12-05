"""Один запрос OSINT без вывода материалов в журнал; дочерние процессы в своей группе."""
import contextlib
import json
import os
import sys

reply = {'status': 500, 'body': {'success': False, 'error': {'code': 'internal', 'message': 'Ошибка обработки задания'}}}
try:
    request = json.load(sys.stdin)
    with open(os.devnull, 'w') as quiet, contextlib.redirect_stdout(quiet), contextlib.redirect_stderr(quiet):
        import service
        handler = service.ROUTES[request['path']]
        result = handler(request['body'])
    reply = {'status': 200, 'body': {'success': True, **result}}
except ValueError:
    reply = {'status': 400, 'body': {'success': False, 'error': {'code': 'bad_request', 'message': 'Некорректные данные задания'}}}
except Exception:
    pass
raw = json.dumps(reply, ensure_ascii=False).encode()
if len(raw) <= 1024 * 1024:
    sys.stdout.buffer.write(raw)
