http.verify_mode = OpenSSL::SSL::VERIFY_NONE
http.verify_mode = OpenSSL::SSL::VERIFY_PEER
Net::HTTP.start(host, port, use_ssl: true, verify_mode: OpenSSL::SSL::VERIFY_NONE)
opts = { :SSLVerifyMode => ::OpenSSL::SSL::VERIFY_NONE }
s.post_connection_check(host) if ctx.verify_mode != OpenSSL::SSL::VERIFY_NONE
raise "insecure" if ctx.verify_mode == ::OpenSSL::SSL::VERIFY_NONE
