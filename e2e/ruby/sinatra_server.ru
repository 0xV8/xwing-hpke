# frozen_string_literal: true

# Sinatra on Puma behind XWingHPKE::Rack::Middleware (impl ruby-sinatra).
# Run: PORT=8080 puma -b tcp://127.0.0.1:8080 sinatra_server.ru
require "json"
require "sinatra/base"
require_relative "common"

class SinatraE2E < Sinatra::Base
  IMPL = "ruby-sinatra"
  use XWingHPKE::Rack::Middleware, **E2E.options # first `use`, outermost
  set :environment, :production
  set :logging, false
  set :host_authorization, { permitted_hosts: [] }

  get("/healthz") { content_type "text/plain"; "ok" }

  post "/echo" do
    body = request.body.read
    content_type :json
    JSON.generate("echo" => JSON.parse(body), "server" => IMPL, "len" => body.bytesize)
  end

  get "/echo" do
    content_type :json
    JSON.generate("query" => request.GET, "server" => IMPL)
  end
end

run SinatraE2E
