# Lab only: the controller (learning, stats) is reachable only on the
# internal compose network, so no password. Production sets RSPAMD_PASSWORD
# and a hashed `password`/`enable_password` here instead.
bind_socket = "*:11334";
secure_ip = "0.0.0.0/0";
secure_ip = "::/0";
