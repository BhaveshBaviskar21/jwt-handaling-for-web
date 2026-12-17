# Blockchain-Based JWT Storage vs Cookies vs LocalStorage — Performance Study

A research prototype that stores **JSON Web Tokens (JWT)** inside per-user **Ethereum smart contracts** instead of the browser, and benchmarks it against the two standard approaches: **HTTP-only cookies** and **localStorage**.

![Node.js](https://img.shields.io/badge/Node.js-339933?logo=nodedotjs&logoColor=white)
![Express](https://img.shields.io/badge/Express-000000?logo=express&logoColor=white)
![MongoDB](https://img.shields.io/badge/MongoDB-47A248?logo=mongodb&logoColor=white)
![Solidity](https://img.shields.io/badge/Solidity-363636?logo=solidity&logoColor=white)
![Web3.js](https://img.shields.io/badge/Web3.js-F16822?logo=web3dotjs&logoColor=white)
![Truffle](https://img.shields.io/badge/Truffle%20%7C%20Ganache-5E464D)
![Python](https://img.shields.io/badge/Python-3776AB?logo=python&logoColor=white)

---

## Research question

Tokens kept in the browser can be stolen through XSS (localStorage) or misused through CSRF (cookies). Can a blockchain act as a tamper-proof token store, and **what does it cost in latency** compared with conventional storage?

## How it works

1. **Register** – user details saved in MongoDB, password hashed with **bcrypt**.
2. **Login (blockchain mode)** – credentials verified, a JWT is signed, then the server **deploys a `jwt_storage` smart contract** from the user's Ethereum address and writes the token into it. Only the **contract address** is stored with the user and returned to the client.
3. **Re-login** – if the user already has a contract with a valid, unexpired token, it is reused, so no new deployment is needed.
4. **Protected API** (`/api/quote`) – the client sends the contract address in `x-access-token`; the server reads the JWT from the chain, verifies it and serves or updates the user's data.

Two alternative back ends implement the same API with the token held in an **HTTP-only, secure cookie** or sent from **localStorage** in a header, so the three approaches can be compared fairly.

### Smart contract (`contracts/jwt_storage.sol`)

`setToken(string)` stores the token and emits `TokenUpdated`; `getToken()` is a gas-free `view` read.

## Benchmark

A Python load-testing script (`pythonSycript/runtimetest.ipynb`) sends concurrent requests (`ThreadPoolExecutor`, 10 workers) to the login and protected endpoints of each variant on a local **Ganache** chain. Raw timings for 1,000 requests per scenario are saved as CSV.

| Storage method | Login / token issue (mean · median) | Token retrieval on protected route (mean · median) |
|---|---|---|
| **Blockchain** (new contract per user) | 1.69 s · 1.56 s | 0.146 s · 0.103 s |
| **HTTP-only cookie** | 0.60 s · 0.60 s | 0.297 s · 0.280 s |
| **localStorage** | 0.85 s · 0.89 s | **0.050 s · 0.044 s** |

**Findings**

- Writing the token on-chain (contract deployment + transaction) makes the first login about **2–3× slower** than conventional methods.
- Reading the token back from the contract is a cheap `view` call and was **faster than the cookie variant** in this setup, though still slower than localStorage.
- Reusing an existing contract on re-login avoids paying the deployment cost again.

## Project structure

```
jwt-handaling-for-web/
├── contracts/jwt_storage.sol         # Token storage contract
├── migrations/  build/  truffle-config.js
├── website/back_end/
│   ├── index.js                      # Express API: blockchain-backed JWT (active version)
│   ├── index file for blockchain     # Same as index.js
│   ├── index file for cookies        # Variant: JWT in HTTP-only cookie
│   ├── index file for localstorage   # Variant: JWT from localStorage header
│   └── modules/user_modules.js       # Mongoose user schema
└── pythonSycript/
    ├── runtimetest.ipynb             # Concurrent load-test script
    └── *.csv                         # Raw benchmark results
```

## How to run

```bash
# 1. Start MongoDB (localhost:27017) and Ganache (127.0.0.1:7545)
# 2. Compile and migrate the contract
truffle migrate --network development
# 3. Start the API (port 21066)
cd website/back_end
npm install
npm run dev
# 4. Run the benchmark notebook in pythonSycript/
```

Before running, update the path to `build/contracts/jwt_storage.json` in `index.js` and set the JWT secret as an environment variable.

## Tech stack

Node.js · Express · MongoDB / Mongoose · bcrypt.js · jsonwebtoken · Solidity · Truffle · Ganache · Web3.js · Python (requests, concurrent.futures) · Jupyter

## Skills demonstrated

`Web security & authentication (JWT)` · `REST API development` · `Smart contracts` · `Web3 integration` · `Performance benchmarking & load testing` · `Experimental design` · `Node.js back end`

## Next steps

- Move the JWT secret and paths into environment variables.
- Measure gas cost per login and test on a public testnet.
- Add a front end and compare security properties (XSS / CSRF) alongside latency.

## Author

**Bhavesh Baviskar** · [GitHub](https://github.com/BhaveshBaviskar21)
