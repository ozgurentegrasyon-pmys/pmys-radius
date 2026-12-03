FROM cserma/pmys-radius:0.1.0@sha256:ec3428087ebe3f73abc83116b48f14e9fd1511eb68674dcd6d8b80280da62887
RUN rm -f /app/.dockerignore /app/Dockerfile
COPY ["service.py", "/app/service.py"]
COPY ["verify.py", "/app/verify.py"]
