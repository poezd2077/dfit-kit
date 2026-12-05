"""Одна генерация: закрытие процесса закрывает соединение с Ollama."""
import json
import sys
import service

try:
    request = json.load(sys.stdin)
    runtime = service.Runtime(request['url'], request['timeout'])
    operation=request.get('operation')
    if operation in ('evaluate','evaluate_embed'):result=runtime.evaluate(request['body'],embedding=operation=='evaluate_embed')
    else:result = runtime.embed(request['body']) if operation=='embed' else runtime.generate(request['body'])
    reply = {'status': 200, 'body': {'success': True, **result}}
except service.ApiError as error:
    reply = {'status': error.status, 'body': {'success': False, 'error': {'code': error.code, 'message': error.message}}}
except Exception:
    reply = {'status': 500, 'body': {'success': False, 'error': {'code': 'internal', 'message': 'Ошибка генерации'}}}
sys.stdout.write(json.dumps(reply, ensure_ascii=False))
