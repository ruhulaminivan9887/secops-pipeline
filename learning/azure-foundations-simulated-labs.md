# Azure foundations: six simulated labs (labITpro free collection)

**Date completed:** 5 Dec 2026
**Environment:** labITpro "Free Azure Base Collection", a browser-based simulation of the Azure portal. No real Azure subscription or cloud resources were used, so this is **practice, not production experience**.
**Why I did it:** Azure appears in 11 of the 41 cybersecurity and IT postings I analysed, and I wanted to connect my on-premises lab (Windows Server, firewall, RDP) to the cloud versions of the same ideas.

## What I built (all in the simulated portal)

| Lab | Task | Real-world idea |
|---|---|---|
| 1 | Create a resource group with environment and owner tags | Organise cloud resources and make them traceable to an owner |
| 2 | Create a virtual network (10.10.0.0/16) and a server subnet, leaving room for a Bastion subnet | Same planning as IP ranges and subnets in my home lab |
| 3 | Deploy a Windows Server 2022 VM with no public IP and no open inbound ports, plus a 32 GiB data disk | Servers should not be reachable from the internet by default |
| 4 | Read the default network security group rules, add an RDP rule scoped to the VirtualNetwork service tag, attach the group to the subnet | A cloud firewall rule that allows RDP only from inside the network |
| 5 | Add a Bastion subnet, deploy Azure Bastion (Basic tier), and open a desktop session to the private VM from the browser | Admin access without exposing RDP to the internet |
| 6 | Create a storage account with a file share and map it as drive Z: on the VM through the Bastion session | The cloud version of a mapped network drive |

## Link to my own lab
In Case 008, an Nmap scan of my lab domain controller showed RDP (3389) and WinRM (5985) open to the whole lab network. The hardening note said to restrict them to an admin host. Labs 3 to 5 practise the cloud pattern for that: no public IP, a firewall rule scoped to the internal network, and Bastion for remote access.

## What this does not show
- No real Azure tenant, billing, monitoring or identity (Entra ID) work.
- No Intune. That is a separate gap I am working on.
- Simulated portals follow a fixed path, so they do not show how I troubleshoot when something breaks.
