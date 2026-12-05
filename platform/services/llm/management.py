"""Одна ограниченная операция с моделями; история живёт до перезапуска сервиса."""
import copy
import datetime
import json
import re
import shutil
import threading
import time
import urllib.error
import urllib.request
import uuid

# Размеры библиотеки Ollama на 2026-12-02; это оценки, теги могут обновляться.
CATALOG = [
    {"name": name, "download_bytes": size, "disk_bytes": size * 2 + 1024**3,
     "memory_bytes": size * 2 + 1024**3, "url": "https://ollama.com/library/" + name.split(":")[0]}
    for name, size in [("qwen3:0.6b", 523000000), ("qwen3:1.7b", 1400000000),
                       ("qwen3:4b-instruct", 2500000000), ("qwen3:8b", 5200000000),
                       ("gemma3:1b", 806000000), ("gemma3:4b", 3400000000), ("bge-m3:567m",1200000000)]
]
LOCAL_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]*(?:/[A-Za-z0-9][A-Za-z0-9_.-]*)?(?::[A-Za-z0-9][A-Za-z0-9_.-]*)?\Z")
HF_NAME = re.compile(
    r"(?:hf\.co|huggingface\.co)/([A-Za-z0-9_][A-Za-z0-9_-]{0,79})"
    r"/([A-Za-z0-9_][A-Za-z0-9_.-]{0,79}):([A-Za-z0-9_][A-Za-z0-9_.-]{0,79})\Z"
)
DIGEST = re.compile(r"(?:sha256:)?[a-f0-9]{64}\Z")


def hf_name(name):
    if not isinstance(name, str) or ".." in name:
        return None
    match = HF_NAME.fullmatch(name)
    return match if match and "cloud" not in match[3].lower() else None


def local_name(name):
    return bool(hf_name(name)) or (
        isinstance(name, str) and len(name) <= 256 and bool(LOCAL_NAME.fullmatch(name))
        and "cloud" not in name.lower() and ".." not in name
        and not ("/" in name and "." in name.split("/")[0])
    )


def now():
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


class Manager:
    def __init__(self, runtime, error, http, request_json, models_dir=""):
        self.runtime, self.error, self.http, self.request_json = runtime, error, http, request_json
        self.models_dir = models_dir
        self.lock = threading.Lock()
        self.jobs = []
        self.active = None
        self.generations = 0
        self.max_seconds = 7200
        self.cancelled = set()
        self.responses = {}

    def busy(self):
        with self.lock:
            return self.active is not None

    def enter_generation(self):
        with self.lock:
            if self.active is not None:
                raise self.error(409, "model_busy", "Выполняется операция с моделью, повторите позже")
            self.generations += 1

    def leave_generation(self):
        with self.lock:
            self.generations -= 1

    def free_bytes(self):
        if not self.models_dir:
            return None
        try:
            return shutil.disk_usage(self.models_dir).free
        except OSError:
            return None

    def state(self):
        with self.lock:
            jobs, busy = copy.deepcopy(self.jobs), self.active is not None
        return {"catalog": CATALOG, "jobs": jobs, "busy": busy, "disk_free_bytes": self.free_bytes()}

    def hf_download_size(self, model):
        match = hf_name(model)
        if not match:
            raise self.error(400, "bad_request", "Нужен репозиторий модели Hugging Face")
        owner, repo, tag = match.groups()
        request = urllib.request.Request(
            f"https://huggingface.co/v2/{owner}/{repo}/manifests/{tag}",
            headers={"Accept": "application/vnd.docker.distribution.manifest.v2+json"},
        )
        try:
            with self.http.open(request, timeout=4) as response:
                raw = response.read(65537)
            if len(raw) > 65536:
                raise ValueError
            manifest = json.loads(raw)
            layers = manifest["layers"]
            if manifest["schemaVersion"] != 2 or not isinstance(layers, list) or not 1 <= len(layers) <= 64:
                raise ValueError
            if not any(layer["mediaType"] == "application/vnd.ollama.image.model" for layer in layers):
                raise ValueError
            # Один и тот же файл может использоваться в нескольких слоях.
            sizes = {}
            for layer in [manifest["config"], *layers]:
                digest, size = layer["digest"], layer["size"]
                if not isinstance(digest, str) or not DIGEST.fullmatch(digest) or type(size) is not int or not 0 <= size <= 1024**4:
                    raise ValueError
                if sizes.setdefault(digest, size) != size:
                    raise ValueError
            total = sum(sizes.values())
            if not 0 < total <= 1024**4:
                raise ValueError
            return total
        except urllib.error.HTTPError as error:
            if error.code in (400, 401, 403, 404, 422):
                raise self.error(400, "hf_model_unavailable", "Модель или версия недоступна. Проверьте ссылку на публичный репозиторий GGUF и тег.") from None
            raise self.error(503, "hf_unavailable", "Hugging Face временно недоступен") from None
        except OSError:
            raise self.error(503, "hf_unavailable", "Не удалось связаться с Hugging Face") from None
        except (ValueError, KeyError, TypeError):
            raise self.error(502, "hf_bad_manifest", "Hugging Face не вернул данные совместимой модели GGUF") from None

    def start(self, body):
        if set(body) - {"action", "model", "operation_id", "download_limit"} or body.get("action") not in ("install", "update", "verify", "delete") or not local_name(body.get("model")):
            raise self.error(400, "bad_request", "Нужны action (install/update/verify/delete) и имя локальной модели")
        action, model = body["action"], body["model"]
        external_download = action in ("install", "update") and bool(hf_name(model))
        download_limit = body.get("download_limit")
        if external_download:
            if type(download_limit) is not int or not 0 < download_limit <= 1024**4:
                raise self.error(400, "bad_request", "Для загрузки из Hugging Face нужен зарезервированный бюджет")
        elif "download_limit" in body:
            raise self.error(400, "bad_request", "Предел загрузки используется для Hugging Face")
        if action == "install" and not external_download and model not in {m["name"] for m in CATALOG}:
            raise self.error(400, "bad_request", "Установка разрешена из каталога платформы или Hugging Face")
        if not self.runtime.url:
            raise self.error(503, "runtime_unavailable", "Ollama не настроен")
        operation_id = body["operation_id"] if "operation_id" in body else uuid.uuid4().hex
        if not isinstance(operation_id,str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,128}",operation_id):
            raise self.error(400,"bad_request","Неверный ID операции")
        with self.lock:
            if operation_id in self.cancelled:
                raise self.error(409,"cancelled","Операция отменена")
            previous=next((j for j in self.jobs if j["id"]==operation_id),None)
            if previous is not None:
                return copy.deepcopy(previous)
            if self.active is not None or self.generations:
                raise self.error(409, "model_busy", "Модель занята генерацией или другой операцией")
            job = {"id": operation_id, "model": model, "action": action, "state": "running", "phase": "starting",
                   "completed": 0, "total": 0, "started_at": now(), "finished_at": None, "error": None}
            self.jobs.insert(0, job)
            del self.jobs[20:]
            self.active = job["id"]
            result = copy.deepcopy(job)
        threading.Thread(target=self.run, args=(job, download_limit), daemon=True).start()
        return result

    def cancel(self, operation_id):
        if not isinstance(operation_id,str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,128}",operation_id):
            raise self.error(400,"bad_request","Неверный ID операции")
        with self.lock:
            if len(self.cancelled)>=10000 and operation_id not in self.cancelled:
                raise self.error(429,"busy","Слишком много отмен")
            self.cancelled.add(operation_id)
            response=self.responses.get(operation_id)
            pending=self.active==operation_id
        if response is not None:
            response.close()
        return {"success":True,"cancel_requested":pending,"stopped":not pending}

    def check_cancel(self, job):
        with self.lock:
            cancelled=job["id"] in self.cancelled
        if cancelled:
            raise self.error(409,"cancelled","Операция отменена")

    def change(self, job, **fields):
        with self.lock:
            job.update(fields)

    def check_model(self, model):
        models = {m["name"]: m for m in self.runtime.models()}
        if model not in models:
            raise self.error(400, "model_missing", "Модель не установлена")
        details = self.request_json(self.runtime.url + "/api/show", {"model": model}, timeout=5)
        if details.get("remote_model") or details.get("remote_host") or not isinstance(details.get("model_info"), dict):
            raise self.error(400, "bad_model", "Нужна установленная локальная модель")
        capabilities = details.get("capabilities")
        if isinstance(capabilities,list) and 'embedding' in capabilities:
            # Управление уже удерживает общий ресурс; probe не входит повторно в manager.
            result=self.request_json(self.runtime.url+'/api/embed',{'model':model,'input':'Проверка смыслового поиска.','truncate':False,'keep_alive':0},timeout=self.runtime.timeout)
            import math
            rows=result.get('embeddings')
            if not isinstance(rows,list) or len(rows)!=1 or not isinstance(rows[0],list) or not 16<=len(rows[0])<=2048 or any(type(v) not in (int,float) or not math.isfinite(v) or abs(v)>1e20 for v in rows[0]) or sum(v*v for v in rows[0])<1e-24:
                raise self.error(502,'verification_failed','Модель не прошла проверку смыслового вектора')
            return models[model]
        if capabilities is not None and (not isinstance(capabilities, list) or "completion" not in capabilities):
            raise self.error(400, "bad_model", "Модель не поддерживает генерацию текста")
        result = self.request_json(self.runtime.url + "/api/generate", {
            "model": model, "prompt": "Ответь одним словом: OK.", "stream": False, "think": False, "keep_alive": 0,
            "options": {"num_predict": 32, "num_ctx": 4096, "temperature": 0},
        }, timeout=self.runtime.timeout)
        if result.get("done") is not True or not isinstance(result.get("response"), str) or not result["response"].strip():
            raise self.error(502, "verification_failed", "Модель не прошла пробную генерацию")
        return models[model]

    def pull(self, job, download_limit):
        request = urllib.request.Request(self.runtime.url + "/api/pull",
            json.dumps({"model": job["model"], "stream": True}).encode(), {"Content-Type": "application/json"})
        layers = {}
        deadline = time.monotonic() + self.max_seconds
        successful = False
        # Первый запрос к Hugging Face может ждать подготовки ссылки на CDN.
        idle_timeout = 90 if download_limit is not None else 30
        with self.http.open(request, timeout=min(idle_timeout, self.max_seconds)) as response:
            with self.lock:
                self.responses[job["id"]]=response
            for _ in range(100000):
                self.check_cancel(job)
                if time.monotonic() > deadline:
                    raise self.error(504, "timeout", "Загрузка превысила два часа")
                try:
                    line = response.readline(16385)
                except TimeoutError:
                    raise self.error(504, "timeout", "Ollama не сообщил о ходе загрузки вовремя") from None
                if not line:
                    break
                if len(line) > 16384:
                    raise self.error(502, "bad_response", "Неверный ответ загрузки")
                event = json.loads(line)
                if not isinstance(event, dict) or event.get("error"):
                    raise self.error(502, "download_failed", "Ollama не смог загрузить модель")
                status = event.get("status", "")
                if not isinstance(status, str):
                    raise ValueError
                digest, total, completed = (event.get(k) for k in ("digest", "total", "completed"))
                if digest is not None:
                    if not isinstance(digest, str) or not DIGEST.fullmatch(digest) or len(layers) >= 256 and digest not in layers:
                        raise ValueError
                    old_total, old_completed = layers.get(digest, (0, 0))
                    total = old_total if total is None else total
                    completed = old_completed if completed is None else completed
                    if type(total) is not int or type(completed) is not int or not 0 <= completed <= total <= 1024**4:
                        raise ValueError
                    layers[digest] = (total, completed)
                total_bytes = sum(x[0] for x in layers.values())
                if download_limit is not None and total_bytes > download_limit:
                    raise self.error(409, "model_size_changed", "Размер модели вырос. Создайте новое задание для загрузки.")
                if status == "success":
                    successful = True
                    break
                phase = "verifying" if "verifying" in status else "writing" if "writing" in status else "downloading" if digest else "manifest"
                self.change(job, phase=phase, total=total_bytes, completed=sum(x[1] for x in layers.values()))
        if not successful:
            raise self.error(502, "download_incomplete", "Загрузка не завершилась успешно")

    def run(self, job, download_limit):
        try:
            self.check_cancel(job)
            models = {m["name"]: m for m in self.runtime.models()}
            action, model = job["action"], job["model"]
            if action == "install" and any(name.lower() == model.lower() for name in models):
                raise self.error(409, "already_installed", "Модель уже установлена; используйте обновление")
            if action != "install" and model not in models:
                raise self.error(400, "model_missing", "Модель не установлена")
            if action in ("install", "update"):
                estimate = next((m["disk_bytes"] for m in CATALOG if m["name"] == model), models.get(model, {}).get("size", 0) * 2 + 1024**3)
                if download_limit is not None:
                    if self.hf_download_size(model) > download_limit:
                        raise self.error(409, "model_size_changed", "Размер модели вырос. Создайте новое задание для загрузки.")
                    estimate = download_limit * 2 + 1024**3
                free = self.free_bytes()
                if free is not None and free < estimate:
                    raise self.error(409, "disk_space", "Недостаточно свободного места для загрузки с запасом")
                self.check_cancel(job)
                self.pull(job, download_limit)
            self.check_cancel(job)
            if action == "delete":
                self.change(job, phase="deleting")
                request = urllib.request.Request(self.runtime.url + "/api/delete", json.dumps({"model": model}).encode(), {"Content-Type": "application/json"}, method="DELETE")
                with self.http.open(request, timeout=10) as response:
                    if response.status != 200:
                        raise ValueError
                if model in {m["name"] for m in self.runtime.models()}:
                    raise self.error(502, "delete_failed", "Ollama не подтвердил удаление модели")
            else:
                self.change(job, phase="testing")
                checked = self.check_model(model)
                self.change(job, digest=checked.get("digest"), size=checked["size"])
            self.check_cancel(job)
            self.change(job, state="succeeded", phase="done")
        except self.error as error:
            self.change(job, state="cancelled" if error.code=="cancelled" else "failed", error={"code": error.code, "message": error.message})
        except Exception:
            self.change(job, state="failed", error={"code": "operation_failed", "message": "Операция Ollama не завершена. Проверьте доступность сервера и повторите."})
        finally:
            with self.lock:
                if job["id"] in self.cancelled:
                    job["state"]="cancelled"
                    job["error"]={"code":"cancelled","message":"Операция отменена"}
                self.responses.pop(job["id"],None)
                job["finished_at"] = now()
                self.active = None
