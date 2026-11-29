# Fixture: clean Ruby — the scanner must report ZERO findings here.
require "open3"
require "yaml"
require "json"
require "securerandom"

# Literal shell commands stay silent.
system("ls", "-la")
output = `ls -la`
Open3.capture3("ls", "-la")

# Plain randomness with no security context stays silent.
dice = rand(6)

# Parameterized queries stay silent (placeholders / hash form).
id = params[:id]
User.where("id = ?", id)
User.where(id: id)
User.where("name = ?", params[:name])
rows = User.find_by_sql(["SELECT * FROM users WHERE id = ?", params[:id]])

# Safe randomness for security-sensitive values.
token = SecureRandom.hex(16)
otp = SecureRandom.random_number(1_000_000)

# Safe deserialization / evaluation alternatives.
data = request.body.read
payload = JSON.parse(data)
settings = YAML.safe_load(File.read("config/settings.yml"))
code = "1 + 1"
result = JSON.parse('{"total": 1}')

# A sink named only in a comment stays silent:
# system(params[:cmd])
note = "never call system(cmd) in this app"
