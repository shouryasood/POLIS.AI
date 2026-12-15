FROM python:3.11-slim

WORKDIR /code

COPY ./requirements.txt /code/requirements.txt
RUN pip install --no-cache-dir --upgrade -r /code/requirements.txt
COPY . .

RUN groupadd --system --gid 10001 polis \
    && useradd --system --uid 10001 --gid polis --create-home polis \
    && mkdir -p /data/uploads \
    && chown -R polis:polis /data

ENV POLIS_DATA_DIR=/data \
    POLIS_UPLOAD_DIR=/data/uploads \
    PYTHONDONTWRITEBYTECODE=1

USER polis
EXPOSE 7860

CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "7860"]