from flask import request, render_template_string, render_template
import requests

def vulnerable_proxy():
    target = request.args.get("url")
    return requests.get(target, timeout=3)

def vulnerable_template():
    template = request.args.get("template")
    return render_template_string(template)

def safe_proxy():
    target = validate_url(request.args.get("url"))
    return requests.get(target, timeout=3)

def safe_template():
    return render_template("page.html", value=request.args.get("value"))
