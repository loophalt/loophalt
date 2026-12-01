# Fixture: clean Ruby — the scanner must report ZERO findings here.
require 'open3'
require 'securerandom'
require 'json'
require 'open-uri'
require 'net/http'

name = params[:name] || 'guest'
User.where("name = ?", name)
User.where(name: name)
User.find_by_sql(["SELECT * FROM users WHERE id = ?", params[:id]])

cmd = params[:cmd] || ''
allowed = %w[resize rotate]
if allowed.include?(cmd)
  puts "action: #{cmd}"
end

system("ls", "-la")
system("ls", cmd)
Open3.capture3("ls", "-la")
`ls -la`
%x[ls -la]

eval("1 + 1")

data = JSON.parse(params[:payload])
doc = YAML.safe_load(params[:yaml])

safe_token = SecureRandom.hex(32)
Digest::SHA256.hexdigest(password) # safe: SHA-256 is not in CRY001's list
Digest::MD5.hexdigest(File.read('logo.png')) # safe: checksum of non-secret data
otp = SecureRandom.random_number(1_000_000)

begin
  File.write("audit.log", entry)
rescue IOError => e # safe: the error is logged
  Rails.logger.warn("audit write failed: #{e.message}")
end
begin
  charge.capture!
rescue Stripe::CardError # safe: re-raised
  raise
end
retries = Integer(ENV.fetch("RETRIES", "3")) rescue 3 # safe: a real fallback value

# a dice roll for the game
dice = rand(1..6)

# system(cmd) is dangerous — a comment naming a sink must stay silent
# params[:id] is validated upstream — a comment naming a source must not taint

user_params = params.require(:user).permit(:name, :email)
@user = User.new(user_params) # safe: Strong Parameters
@account.update(params[:account].permit(:name)) # safe: inline permit
User.new(name: params[:name]) # safe: explicit keys

URI.open("https://example.com/feed.xml").read # safe: fixed URL
feed = Net::HTTP.get(URI("https://example.com/api")) # safe: fixed URL
HTTParty.get("https://example.com/status") # safe: fixed URL
RestClient.get("https://example.com/status") # safe: fixed URL
Faraday.get("https://example.com/health") # safe: fixed URL
open("https://example.com/feed.xml") # safe: fixed URL (open-uri)
URI.open('https://example.com/#{feed}') # safe: single quotes, no interpolation

# Net::HTTP.get(params[:url]) in a comment must stay silent
