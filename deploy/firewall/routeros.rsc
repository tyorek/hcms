# Documentation addresses only. Replace 192.0.2.0/24 and 192.0.2.20 before import.
# Limit the admin UI and the device protocols to the admin VLAN and the HCMS node.
/ip firewall address-list
add list=hcms-admin address=192.0.2.0/24 comment=admin-vlan
add list=hcms-node address=192.0.2.20 comment=hcms-lxc
/ip firewall filter
add chain=input src-address-list=hcms-admin protocol=tcp dst-port=443 action=accept comment=hcms-admin-ui
add chain=input protocol=tcp dst-port=443 action=drop comment=hcms-admin-ui-else
add chain=forward src-address-list=hcms-node protocol=tcp dst-port=22,5986,5380,443 action=accept comment=hcms-to-targets
add chain=forward protocol=tcp dst-port=5986,5380 action=drop comment=block-other-management
