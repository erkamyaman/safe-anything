def run(params)
  `ls #{params[:d]}`
  system("rm #{params[:f]}")
  `uptime`
  exec("kill #{params[:p]}")
  %x(ls #{params[:q]})
  system("true")
end

def run_long(params)
  out = `
    git clone #{params[:u]}
  `
  %x(
    tar xf #{params[:a]}
  )
  `
    uptime
  `
end
