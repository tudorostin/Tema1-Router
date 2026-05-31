#include "protocols.h"
#include "queue.h"
#include "lib.h"

#include <string.h>
#include <arpa/inet.h>

#define MASKED_PREFIX(entry) (ntohl((entry)->prefix & (entry)->mask))

int compare(const void *a, const void *b) {
    struct route_table_entry *entry_a = (struct route_table_entry *)a;
    struct route_table_entry *entry_b = (struct route_table_entry *)b;

    if (MASKED_PREFIX(entry_a) != MASKED_PREFIX(entry_b))
        return ntohl(entry_a->prefix & entry_a->mask) < ntohl(entry_b->prefix & entry_b->mask);
    else {
        return ntohl(entry_a->mask) < ntohl(entry_b->mask);
    }
}

struct route_table_entry *binary_search_route(uint32_t dest, struct route_table_entry *rtable, int left, int right, struct route_table_entry *best) {
    if (left > right) return best;

    int mid = (left + right) / 2;

    uint32_t dest_masked = ntohl(dest & rtable[mid].mask);
    uint32_t prefix_masked = ntohl(rtable[mid].prefix & rtable[mid].mask);

    if (dest_masked == prefix_masked) {
        return binary_search_route(dest, rtable, left, mid - 1, &rtable[mid]);
    } else if (dest_masked > prefix_masked) {
        return binary_search_route(dest, rtable, left, mid - 1, best);
    } else {
        return binary_search_route(dest, rtable, mid + 1, right, best);
    }
}

void icmp_error(char *buf, int interface, struct ether_hdr *eth_hdr, struct ip_hdr *ip_hdr, uint8_t type) {

        unsigned long ether_size = sizeof(struct ether_hdr);
        unsigned long ip_size = sizeof(struct ip_hdr);
        unsigned long icmp_size = sizeof(struct icmp_hdr);

    char new_buf[ether_size + ip_size + icmp_size + 8];

    // Ethernet header
    struct ether_hdr *new_eth_hdr = (struct ether_hdr *) new_buf;
    new_eth_hdr->ethr_type = htons(IPV4_IDENTIFIER);
    get_interface_mac(interface, new_eth_hdr->ethr_shost);

    // IP header
    struct ip_hdr *new_ip_hdr = (struct ip_hdr *)(new_buf + ether_size);
    new_ip_hdr->tos = 0; 
    new_ip_hdr->frag = 0;          
    new_ip_hdr->ver = 4;
    new_ip_hdr->ihl = 5;
    new_ip_hdr->id = 4;           
    new_ip_hdr->proto = 1;         // ICMP
    // ICMP header
    struct icmp_hdr *icmp_hdr = (struct icmp_hdr *)(new_buf + ether_size + ip_size);
    icmp_hdr->mtype = type;
    icmp_hdr->mcode = 0;

    // Send packet
    send_to_link(ether_size + ip_size + icmp_size + 8, new_buf, interface);
}




int main(int argc, char *argv[])
{
	char buf[MAX_PACKET_LEN];

	// Do not modify this line
	init(argv + 2, argc - 2);


	// Citim tabela de rutare
    struct route_table_entry *rtable = malloc(sizeof(struct route_table_entry) * 100000);
    if(!rtable) {
        printf("rtable not malloc");
        exit(1);
    }
    int rtable_size = read_rtable(argv[1], rtable);
    qsort(rtable, rtable_size, sizeof(struct route_table_entry), compare);


	// Citește tabela ARP
    struct arp_table_entry *arp_table = malloc(sizeof(struct arp_table_entry) * 10);
    if(!arp_table) {
        printf("arp_table not malloc");
        exit(1);
    }
    int arp_table_size = parse_arp_table("arp_table.txt", arp_table);

	while (1) {

		size_t interface;
        size_t len;

		interface = recv_from_any_link(buf, &len);
        if(interface >= ROUTER_NUM_INTERFACES) {
            exit(1);
        }



    // TODO: Implement the router forwarding logic
    /* Note that packets received are in network order,
		any header field which has more than 1 byte will need to be conerted to
		host order. For example, ntohs(eth_hdr->ether_type). The oposite is needed when
		sending a packet on the link, */

		if (len < sizeof(struct ether_hdr) + sizeof(struct ip_hdr)) {
			printf("len < sizeof(headers)\n");
            continue; // Pachet invalid
        }

		struct ether_hdr *eth_hdr = (struct ether_hdr *)buf;

        // Verificam dacă e pachet IP
        if (ntohs(eth_hdr->ethr_type) != IPV4_IDENTIFIER) {
			printf("not IP pachet\n");
			continue;
		}

        struct ip_hdr *ip_hdr = (struct ip_hdr *)(buf + sizeof(struct ether_hdr));

        // Verificăm checksum
        uint16_t received_cksum = ntohs(ip_hdr->checksum);
        ip_hdr->checksum = 0;
        uint16_t computed_cksum = checksum((uint16_t *)ip_hdr, sizeof(struct ip_hdr));
            if (received_cksum != computed_cksum) {
                printf("bad checksum\n");
                    continue;
            }   

        // Decrementăm TTL
        if (ip_hdr->ttl <= 1) {
			printf("expired TTL\n");
            icmp_error(buf, interface, eth_hdr, ip_hdr, 11);
			continue;
		} else {
            ip_hdr->ttl--;
        }

        // Recalculăm checksum
        ip_hdr->checksum = 0;
        ip_hdr->checksum = htons(checksum((uint16_t *)ip_hdr, sizeof(struct ip_hdr)));

        if (ip_hdr->dest_addr == inet_addr(get_interface_ip(interface))) {
            // Trimitem un răspuns ICMP Echo

            // Obținem header-ul ICMP
            struct icmp_hdr *icmp_hdr = (struct icmp_hdr *) (buf + sizeof(struct ether_hdr) + sizeof(struct ip_hdr));

            // Echo (type 0, code 0)
            icmp_hdr->mtype = 0;
            icmp_hdr->mcode = 0;

            // Trimitem pachetul modificat pe interfața corespunzătoare
            send_to_link(len, buf, interface);
            continue;  // Continuăm cu procesarea pachetului
        }

        // Căutăm ruta cea mai buna (Longest Match Prefix) 
        struct route_table_entry *best_route = binary_search_route(ip_hdr->dest_addr, rtable, 0, rtable_size - 1, NULL);

        if (!best_route) {
			printf("no route\n");
            icmp_error(buf, interface, eth_hdr, ip_hdr, 3);
			continue;
		}

        uint8_t next_hop_mac[6] = {0x00, 0x00, 0x00, 0x00, 0x00, 0x00}; // dummy
		uint8_t x[6] = {0x00, 0x00, 0x00, 0x00, 0x00, 0x00}; // dummy
        uint8_t my_mac[6];
        get_interface_mac(best_route->interface, my_mac);

		for(int i = 0; i < arp_table_size; i++) {
			if (arp_table[i].ip == best_route->next_hop) {
                memcpy(next_hop_mac, arp_table[i].mac, 6);
                break;
            }
		}

		if(memcmp(next_hop_mac, x, 6) == 0) {
			printf("no mac entry\n");
			continue;
		}


        // Updatăm antetul Ethernet
        memcpy(eth_hdr->ethr_shost, my_mac, 6);
        memcpy(eth_hdr->ethr_dhost, next_hop_mac, 6);

        // Trimitem pachetul
        send_to_link(len, buf, best_route->interface);
    }
}

