# frozen_string_literal: true

# Plain Rack app on Puma behind XWingHPKE::Rack::Middleware (impl ruby-rack).
# Run: PORT=8080 puma -b tcp://127.0.0.1:8080 rack_server.ru
require "json"
require "rack"
require_relative "common"

IMPL = "ruby-rack"
APP = lambda do |env|
  json = ->(obj) { [200, { "content-type" => "application/json" }, [JSON.generate(obj)]] }
  case [env["REQUEST_METHOD"], env["PATH_INFO"]]
  when ["GET", "/healthz"] then [200, { "content-type" => "text/plain" }, ["ok"]]
  when ["POST", "/echo"]
    body = env["rack.input"].read
    json.call("echo" => JSON.parse(body), "server" => IMPL, "len" => body.bytesize)
  when ["GET", "/echo"]
    json.call("query" => Rack::Utils.parse_query(env["QUERY_STRING"]), "server" => IMPL)
  else [404, { "content-type" => "text/plain" }, ["not found"]]
  end
end

use XWingHPKE::Rack::Middleware, **E2E.options
run APP
