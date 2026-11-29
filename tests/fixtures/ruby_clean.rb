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

# Safe argv forms: a literal command with separate argv arguments never
# goes through a shell, even when an argument is tainted (PR #186).
arg1 = params[:dir]
system("ls", arg1)
exec("ls", "-la", arg1)
Open3.capture3("ls", arg1)
system(["ls", "-la"])
system(["ls"], arg1)

# A source word inside a string literal is text, not taint (PR #186).
x = "params are accepted"
User.where(x)

# rand( inside message text is not a rand() call (PR #186).
puts "call rand(5) to make a token"

# A formatted string reassigned to a literal is static at the sink,
# and a sink before the interpolated assignment sees no interpolation.
q = "name = '#{id}'"
q = "name = 'admin'"
User.where(q)
User.where(q2)
q2 = "name = '#{id}'"

# A method definition named system is not a call (PR #186).
def system(cmd)
  cmd
end
