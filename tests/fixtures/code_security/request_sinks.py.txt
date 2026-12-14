from flask import request, render_template_string, render_template
import requests

def vulnerable_proxy():
    target = request.args.get("url")
    return requests.get(target, timeout=3)

def vulnerable_template():
    template = request.args.get("template")
    return render_template_string(template)

ALLOWED_ENDPOINT = "https://api.example.com"

def safe_proxy():
    return requests.get(ALLOWED_ENDPOINT, timeout=3)

def safe_template():
    return render_template("page.html", value=request.args.get("value"))
