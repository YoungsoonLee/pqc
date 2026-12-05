FROM golang:1.22
ENV GODEBUG=tlsmlkem=0
RUN openssl req -x509 -newkey rsa:2048 -nodes -keyout key.pem -out cert.pem -days 3650 -subj /CN=x
