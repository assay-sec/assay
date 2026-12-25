ARG BASE=debian
FROM --platform=linux/amd64 node:20 AS build
FROM node:20-slim@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
FROM build AS final
FROM scratch
FROM ${BASE}
FROM registry.example.com:5000/team/app
