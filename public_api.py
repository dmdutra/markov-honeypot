"""Synthetic public resources, isolated from the administrative application."""
from secrets import token_hex

from flask import Blueprint, abort, request


public = Blueprint("public", __name__)

PROJECTS = (
    {"id": 101, "name": "Workspace migration", "status": "active"},
    {"id": 102, "name": "Quarterly reporting", "status": "active"},
    {"id": 103, "name": "Asset inventory", "status": "archived"},
)
TASKS = {
    101: [
        {"id": 401, "title": "Review workspace permissions", "status": "open"},
        {"id": 402, "title": "Import project metadata", "status": "completed"},
    ],
    102: [{"id": 403, "title": "Prepare summary", "status": "open"}],
    103: [{"id": 404, "title": "Archive inventory", "status": "completed"}],
}
MODEL = {"id": "atlas-chat", "object": "model"}


@public.get("/")
@public.get("/api")
@public.get("/api/v1")
def index():
    return {"name": "Atlas API", "version": "v1", "links": {
        "health": "/health", "projects": "/api/v1/projects",
        "models": "/v1/models", "profile": "/api/v1/me",
    }}


@public.post("/")
def receive():
    # Never echo or execute submitted content.
    request_id = token_hex(16)
    return {"received": True, "request_id": request_id}, 200, {
        "X-Request-ID": request_id, "Cache-Control": "no-store"}


@public.get("/health")
@public.get("/api/v1/status")
def health():
    return {"status": "ok", "version": "v1"}


@public.get("/v1/models")
def models():
    return {"object": "list", "data": [MODEL]}


@public.get("/v1/models/<model_id>")
def model(model_id):
    if model_id != MODEL["id"]:
        abort(404)
    return MODEL


def collection(items, states):
    try:
        page = int(request.args.get("page", "1"))
        limit = int(request.args.get("limit", "20"))
    except ValueError:
        return {"error": "page and limit must be integers"}, 400
    if not (1 <= page <= 1000000 and 1 <= limit <= 100):
        return {"error": "Invalid pagination range"}, 400
    status = request.args.get("status")
    if status is not None:
        if status not in states:
            return {"error": "Invalid status", "allowed": states}, 400
        items = [item for item in items if item["status"] == status]
    start = (page - 1) * limit
    return {"data": items[start:start + limit], "page": page, "limit": limit,
            "total": len(items), "has_more": start + limit < len(items)}


def find(items, key):
    for item in items:
        if str(item["id"]) == key:
            return item
    abort(404)


def project_resource(item):
    path = f"/api/v1/projects/{item['id']}"
    return {**item, "links": {"self": path, "tasks": path + "/tasks"}}


@public.get("/api/v1/projects")
def projects():
    return collection([project_resource(item) for item in PROJECTS], ["active", "archived"])


@public.get("/api/v1/projects/<project_id>")
def project(project_id):
    return project_resource(find(PROJECTS, project_id))


@public.get("/api/v1/projects/<project_id>/tasks")
def tasks(project_id):
    project = find(PROJECTS, project_id)
    return collection(TASKS[project["id"]], ["open", "completed"])


@public.get("/api/v1/projects/<project_id>/tasks/<task_id>")
def task(project_id, task_id):
    project = find(PROJECTS, project_id)
    return find(TASKS[project["id"]], task_id)


@public.get("/api/v1/me")
@public.get("/api/v1/users/<user_id>")
@public.post("/api/v1/projects")
@public.route("/api/v1/projects/<project_id>", methods=["PUT", "PATCH", "DELETE"])
@public.post("/api/v1/projects/<project_id>/tasks")
@public.route("/api/v1/projects/<project_id>/tasks/<task_id>", methods=["PUT", "PATCH", "DELETE"])
def protected(**_):
    return {"error": "Authentication required"}, 401, {
        "WWW-Authenticate": 'Bearer realm="atlas"', "Cache-Control": "no-store"}
