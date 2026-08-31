netsh advfirewall firewall add rule name="Backend API from .40" dir=in action=allow protocol=TCP localport=8000 remoteip=192.168.10.21
