# Read-only web view of FTP session sandboxes. Standard library only, so no pip install.
FROM python:3.13.18-slim-bookworm
# Same UID as the FTP server, which owns the sandboxes (mode 0700).
RUN groupadd --system --gid 10001 ftp \
    && useradd --system --uid 10001 --gid ftp --no-create-home --shell /usr/sbin/nologin ftp
WORKDIR /app
COPY viewer.py ./
COPY static ./static
ENV MYFTP_SANDBOX=/sessions PYTHONDONTWRITEBYTECODE=1
USER ftp
EXPOSE 8080
CMD ["python3", "-u", "viewer.py", "8080"]
