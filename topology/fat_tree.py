# sudo mn --custom topology/fat\ _tree.py --topo fat4 --switch ovsbr --controller none
from mininet.topo import Topo


class FatTree(Topo):

    def build(self):

        # =========================
        # 1. 创建核心层交换机
        # =========================

        core = {}

        for i in range(17, 21):
            core[i] = self.addSwitch(
                's' + str(i),
                stp=True
            )

        host_id = 1

        # =========================
        # 2. 创建4个Pod
        # =========================

        for pod in range(4):

            # 每个Pod两台Edge交换机
            edge_ids = [
                1 + pod * 4,
                2 + pod * 4
            ]

            # 每个Pod两台Aggregation交换机
            agg_ids = [
                3 + pod * 4,
                4 + pod * 4
            ]

            edges = []
            aggs = []

            # 创建Edge
            for sid in edge_ids:
                sw = self.addSwitch(
                    's' + str(sid),
                    stp=True
                )
                edges.append(sw)

            # 创建Aggregation
            for sid in agg_ids:
                sw = self.addSwitch(
                    's' + str(sid),
                    stp=True
                )
                aggs.append(sw)

            # =========================
            # 3. Edge与Aggregation全连接
            # =========================

            for edge in edges:
                for agg in aggs:
                    self.addLink(edge, agg)

            # =========================
            # 4. Aggregation连接Core
            # =========================

            self.addLink(aggs[0], core[17])
            self.addLink(aggs[0], core[18])

            self.addLink(aggs[1], core[19])
            self.addLink(aggs[1], core[20])

            # =========================
            # 5. Edge连接Host
            # =========================

            for edge in edges:

                for _ in range(2):

                    host = self.addHost(
                        'h' + str(host_id)
                    )

                    self.addLink(host, edge)

                    host_id += 1


topos = {
    'fat4': FatTree
}
