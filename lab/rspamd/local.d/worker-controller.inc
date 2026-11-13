# Lab only: the controller (learning, stats) is reachable only on the
# internal compose network, so no password. Production sets RSPAMD_PASSWORD
# and mounts lab/rspamd/prod/worker-controller.inc over this file instead.
bind_socket = "*:11334";
secure_ip = "0.0.0.0/0";
secure_ip = "::/0";
