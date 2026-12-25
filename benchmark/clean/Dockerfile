# The clean benchmark app (oracle-precision): stdlib Python, no dependency, no secret, no flaw.
FROM python:3.12-slim
WORKDIR /srv
COPY app /srv/app
USER nobody
HEALTHCHECK CMD ["python", "-c", "import urllib.request as u; u.urlopen('http://127.0.0.1:8080/health')"]
EXPOSE 8080
CMD ["python", "/srv/app/server.py"]
