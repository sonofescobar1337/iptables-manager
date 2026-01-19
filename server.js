require('dotenv').config();
const express = require('express');
const path = require('path');
const cookieParser = require('cookie-parser');
const bodyParser = require('body-parser');
const morgan = require('morgan');
const helmet = require('helmet');

// Services & Middleware
const verifyToken = require('./middleware/auth');
const iptables = require('./services/iptables');
const authRoutes = require('./routes/auth');

const app = express();
const PORT = process.env.PORT || 3000;

// View Engine
app.set('view engine', 'ejs');
app.set('views', path.join(__dirname, 'views'));

// Middleware
app.use(helmet({
    contentSecurityPolicy: false // Disabled for CDN scripts simplicity in this context
}));
app.use(morgan('dev'));
app.use(bodyParser.urlencoded({ extended: true }));
app.use(bodyParser.json());
app.use(cookieParser());
app.use(express.static(path.join(__dirname, 'public')));

// Routes
app.use('/', authRoutes);

// Helper to format chains for view
const formatChains = (rules) => {
    const chains = {};
    if (!rules) return chains;

    rules.forEach(rule => {
        if (!chains[rule.chain]) {
            chains[rule.chain] = { policy: rule.policy, rules: [] };
        }
        chains[rule.chain].rules.push(rule);
    });
    return chains;
};

// Protected Routes
app.get('/', verifyToken, async (req, res) => {
    try {
        const rules = await iptables.getRules('filter');
        const chains = formatChains(rules);

        res.render('dashboard', {
            user: req.user,
            chains: chains,
            chainNames: Object.keys(chains),
            activeTable: 'filter',
            pageTitle: 'Filter Table',
            error: null
        });
    } catch (err) {
        res.render('dashboard', {
            user: req.user,
            chains: {},
            chainNames: [],
            error: 'Failed to Fetch Rules: ' + err.message + '. Make sure to run the server with sudo.',
            activeTable: 'filter',
            pageTitle: 'Filter Table'
        });
    }
});

// NAT Table Route
app.get('/nat', verifyToken, async (req, res) => {
    try {
        const rules = await iptables.getRules('nat');
        const chains = formatChains(rules);

        res.render('dashboard', {
            user: req.user,
            chains: chains,
            chainNames: Object.keys(chains),
            activeTable: 'nat',
            pageTitle: 'NAT Table',
            error: null
        });
    } catch (err) {
        res.render('dashboard', {
            user: req.user,
            chains: {},
            chainNames: [],
            error: 'Failed to Fetch NAT Rules: ' + err.message + '. Make sure to run the server with sudo.',
            activeTable: 'nat',
            pageTitle: 'NAT Table'
        });
    }
});

// API Routes for Rules
app.post('/api/add-rule', verifyToken, async (req, res) => {
    const { table, chain, rule } = req.body;
    try {
        await iptables.addRule(table, chain, rule);
        res.redirect(table === 'nat' ? '/nat' : '/');
    } catch (err) {
        // Render with error - simpler for now than JSON API for this MPA structure
        res.redirect(`/?error=${encodeURIComponent('Failed to add rule: ' + err)}`);
    }
});

app.post('/api/delete-rule', verifyToken, async (req, res) => {
    const { table, chain, ruleNumber } = req.body;
    try {
        await iptables.deleteRule(table, chain, ruleNumber);
        res.redirect(table === 'nat' ? '/nat' : '/');
    } catch (err) {
        res.redirect(`/?error=${encodeURIComponent('Failed to delete rule: ' + err)}`);
    }
});

// Start Server
app.listen(PORT, () => {
    console.log(`Server running on http://localhost:${PORT}`);
    console.log(`Admin access: Username=${process.env.ADMIN_USERNAME}`);
});
