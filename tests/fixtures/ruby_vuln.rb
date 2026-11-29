# Fixture: vulnerable Ruby (intentionally insecure — scanner must flag)
require "open3"
require "yaml"

# --- taint sources: params, cookies, request.body, STDIN/gets ---
name = params[:name] # tainted
User.where("name = '#{name}'") # SQLI005 (interpolation)

id = params[:id] # tainted
User.where("id = #{id}") # SQLI005 (interpolation)

rows = User.find_by_sql("SELECT * FROM users WHERE id = #{id}") # SQLI005

q = "SELECT * FROM users WHERE name = '#{name}'" # formatted string var
User.where(q) # SQLI005 (formatted string var)

query = params[:q] # tainted
User.where(query) # SQLI005 (tainted var as the whole query)

cmd = params[:cmd] # tainted
system(cmd) # CMD005 (tainted)
system("ls #{cmd}") # CMD005 (interpolation)
output = `echo #{name}` # CMD005 (backticks)
exec("ls #{cmd}") # CMD005
Open3.capture3("ls #{cmd}") # CMD005

code = params[:code] # tainted
eval(code) # EVAL001
obj.instance_eval(code) # EVAL001
eval("1 + #{code}") # EVAL001 (interpolated string)

data = request.body.read # tainted
obj = Marshal.load(data) # DESER001 (tainted)
doc = YAML.load(params[:yaml]) # DESER001

token = rand(1000000) # RAND005

input = gets.chomp # tainted (STDIN/gets)
system(input) # CMD005

theme = cookies[:theme] # tainted
eval(theme) # EVAL001

# A sink named only in a comment must stay silent:
# system(params[:cmd])
# eval(params[:code])
msg = "never call system(cmd) in this app" # CMD005-safe: sink inside a string

# Instance-variable copy keeps taint (PR #186).
@raw = params[:q]
query = @raw
User.where(query) # SQLI005 (tainted instance-var copy)

# A weak rand() next to an unrelated SecureRandom use still fires (PR #186).
otp = rand(100000); token = SecureRandom.hex(16) # RAND005
