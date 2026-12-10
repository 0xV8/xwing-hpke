# frozen_string_literal: true

# ActiveRecord on sqlite3 (impl ruby-activerecord).
# Run: ruby db_activerecord.rb --db f.db write --rows 3 --tag T | read
require "json"
require "active_record"
require "optparse"
require "xwing_hpke"
require "xwing_hpke/active_record"

opts = {}
OptionParser.new do |o|
  o.on("--db F") { |v| opts[:db] = v }
  o.on("--rows N", Integer) { |v| opts[:rows] = v }
  o.on("--tag T") { |v| opts[:tag] = v }
end.parse!
cmd = ARGV.shift

ActiveRecord::Base.establish_connection(adapter: "sqlite3", database: opts[:db])
ActiveRecord::Base.connection.execute(
  "CREATE TABLE IF NOT EXISTS people(id INTEGER PRIMARY KEY, name TEXT, ssn TEXT, profile TEXT)"
)

class Person < ActiveRecord::Base
  self.table_name = "people"
  pq_encrypts :ssn                       # keyring from XWING_HPKE_KEYS
  pq_encrypts :profile, type: :json
end

begin
  if cmd == "write"
    opts[:rows].times do |i|
      Person.create!(name: "#{opts[:tag]}-#{i}", ssn: "#{opts[:tag]}-ssn-#{i}", profile: { "impl" => opts[:tag], "i" => i })
    end
    puts JSON.generate("impl" => "ruby-activerecord", "wrote" => opts[:rows])
  else
    rows = Person.order(:id).map { |r| { "id" => r.id, "name" => r.name, "ssn" => r.ssn, "profile" => r.profile } }
    puts JSON.generate(rows)
  end
rescue XWingHPKE::XWingHPKEError => e
  warn "error: #{e.code}"
  exit 1
end
