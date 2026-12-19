def run(params)
  `ls #{params[:d]}`
  system("rm #{params[:f]}")
  `uptime`
  exec("kill #{params[:p]}")
  %x(ls #{params[:q]})
  system("true")
end
