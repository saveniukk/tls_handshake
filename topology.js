module.exports = {
    A: { port: 6001, neighbors: ['B', 'C'] },
    B: { port: 6002, neighbors: ['A', 'D'] },
    C: { port: 6003, neighbors: ['A', 'D'] },
    D: { port: 6004, neighbors: ['B', 'C', 'E'] },
    E: { port: 6005, neighbors: ['D'] }
};