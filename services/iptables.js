const { exec } = require('child_process');

const executeCommand = (command) => {
    return new Promise((resolve, reject) => {
        exec(command, (error, stdout, stderr) => {
            if (error) {
                console.error(`Error executing command: ${command}`, error);
                // For development on non-Linux/non-root environments, we might want to return mock data or handle gracefully
                // reject(error); 
                // For now, let's reject to be strict, but in a real dev env without sudo we might fail.
                reject(stderr || error.message);
                return;
            }
            resolve(stdout);
        });
    });
};

const parseRules = (stdout) => {
    const lines = stdout.split('\n');
    const rules = [];
    let currentChain = null;
    let policy = null;

    lines.forEach(line => {
        if (line.startsWith('Chain')) {
            // Chain INPUT (policy ACCEPT)
            const parts = line.split(' ');
            currentChain = parts[1];
            policy = parts[3] ? parts[3].replace(')', '') : 'UNKNOWN';
        } else if (line.trim() === '' || line.startsWith('num')) {
            return;
        } else {
            // 1    ACCEPT     tcp  --  0.0.0.0/0            0.0.0.0/0            tcp dpt:22
            // Use regex or split by whitespace
            const parts = line.trim().split(/\s+/);
            if (parts.length >= 6) {
                rules.push({
                    chain: currentChain,
                    policy: policy,
                    num: parts[0],
                    target: parts[1],
                    prot: parts[2],
                    opt: parts[3],
                    source: parts[4],
                    destination: parts[5],
                    options: parts.slice(6).join(' ')
                });
            }
        }
    });

    return rules;
};

const getRules = async (table = 'filter') => {
    // sudo is required for iptables. -n prevents hanging if password is required.
    try {
        const stdout = await executeCommand(`sudo -n iptables -t ${table} -L -n --line-numbers`);
        return parseRules(stdout);
    } catch (error) {
        // Fallback for dev environment if sudo fails or not present
        console.warn("Failed to fetch real iptables rules (sudo might be needed):", error);
        throw new Error("Iptables command failed. Ensure the server is running with root privileges (sudo). Details: " + error);
    }
};

const addRule = async (table, chain, rule) => {
    // rule string example: "-p tcp --dport 80 -j ACCEPT"
    // Security check: simple sanitation to prevent trivial injection, though sudo access implies trust.
    // Ideally use array arguments with spawn, but iptables syntax is complex.
    const command = `sudo -n iptables -t ${table} -A ${chain} ${rule}`;
    return executeCommand(command);
};

const deleteRule = async (table, chain, ruleNumber) => {
    const command = `sudo -n iptables -t ${table} -D ${chain} ${ruleNumber}`;
    return executeCommand(command);
};

module.exports = {
    getRules,
    addRule,
    deleteRule
};
