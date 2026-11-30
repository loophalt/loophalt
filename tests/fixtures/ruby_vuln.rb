# Fixture: vulnerable Ruby (intentionally insecure — scanner must flag)
require 'open3'
require 'securerandom'

name = params[:name] # tainted
User.where("name = '#{name}'") # SQLI005 (tainted interpolation)
User.find_by_sql("SELECT * FROM users WHERE id = #{params[:id]}") # SQLI005 (direct source)
User.where(name: name) # safe: hash conditions are parameterized
User.where("name = ?", name) # safe: placeholder

q = "SELECT * FROM users WHERE name = '#{name}'" # formatted
User.where(q) # SQLI005 (formatted var)

cmd = params[:cmd] # tainted
system(cmd) # CMD005 critical (tainted)
system("ls #{params[:dir]}") # CMD005 (interpolation)
system("ls", "-la") # safe: array form, no shell
system("ls", params[:dir]) # safe: array form, tainted arg is argv
`rm -rf #{params[:path]}` # CMD005 (backticks)
`ls -la` # safe: literal backticks
exec(params[:cmd]) # CMD005
Open3.capture3("convert #{params[:file]} out.png") # CMD005 (Open3)
Open3.capture3("ls", "-la") # safe: array form
%x[echo #{params[:msg]}] # CMD005 (%x)

expr = params[:expr]
eval(expr) # EVAL004 critical
eval("1+1") # safe: literal
instance_eval(params[:code]) # EVAL004

obj = Marshal.load(params[:data]) # DESER003 (tainted)
stored = File.read('data.bin')
obj2 = Marshal.load(stored) # DESER003 (dynamic data, medium)
obj3 = Marshal.load("fixed") # safe: constant
doc = YAML.load(params[:yaml]) # DESER003 (YAML.load)
doc2 = YAML.safe_load(params[:yaml]) # safe: safe_load
doc3 = YAML.load(File.read('config.yml')) # DESER003 (YAML.load dynamic)

token = rand(1_000_000) # RAND005 (weak randomness for token)
otp = rand(100000..999999) # RAND005 (OTP)
safe_token = SecureRandom.hex(32) # safe: SecureRandom

Digest::MD5.hexdigest(password) # CRY001 (MD5 password hash)
Digest::SHA1.hexdigest(password) # CRY002 (SHA-1 password hash)

@user = User.new(params[:user]) # MASS001 (raw params)
@account.update(params[:account]) # MASS001
User.create(params[:user]) # MASS001
user.assign_attributes(params[:user]) # MASS001
attrs = params[:user] # tainted
User.new(attrs) # MASS001 (tainted var)
@user.update_attributes(params[:user]) # MASS001
User.create!(params[:user]) # MASS001 (bang variant)

f = params[:file] # tainted
File.read("/var/data/" + f) # PATH002 (tainted concat into path)
File.read(File.join("uploads", params[:f])) # PATH002 (File.join)
File.read("uploads/#{params[:file]}") # PATH002 (interpolation)
path = "uploads/" + params[:file]
File.read(path) # PATH002 (joined var)
File.read("/etc/hosts") # safe: literal path
File.read(File.join("uploads", File.basename(params[:f]))) # safe: basename
