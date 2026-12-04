FROM golang:1.22-alpine AS gobuild
WORKDIR /src
COPY go/ .
RUN go test -v ./... && go build -o /patchpulse .

FROM python:3.12-slim
WORKDIR /app
COPY --from=gobuild /patchpulse /usr/local/bin/patchpulse
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY . .
EXPOSE 8044
CMD ["uvicorn", "api.main:app", "--host", "0.0.0.0", "--port", "8044"]
