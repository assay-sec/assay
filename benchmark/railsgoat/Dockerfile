# The pinned commit's own Dockerfile forces linux/amd64, which crashes under emulation on arm64
# hosts. This one is the same recipe on the host's native platform, fetching the pinned commit.
FROM ruby:3.4.1
RUN apt-get update -qq && apt-get install -y build-essential libpq-dev nodejs git
WORKDIR /myapp
ARG COMMIT=f5951f13089d85c979de09e7da3c8c0fb982f94a
RUN git clone -q https://github.com/OWASP/railsgoat . && git checkout -q $COMMIT
RUN gem install bundler && bundle install
