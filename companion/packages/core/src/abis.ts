import { parseAbi } from "viem";

export const accountFactoryAbi = parseAbi([
  "function getAddress(bytes32 pkSeed, bytes32 pkRoot, uint256 salt) view returns (address)",
  "function createAccount(bytes32 pkSeed, bytes32 pkRoot, uint256 salt) returns (address)",
  "function codeStore() view returns (address)",
]);

export const accountAbi = parseAbi([
  "function publicKey() view returns (bytes32 pkSeed, bytes32 pkRoot)",
  "function rotateKey(bytes32 pkSeed, bytes32 pkRoot)",
  "function recordSponsor(bytes32 sigHash)",
  "function sponsoredBy(bytes32 sigHash, address sponsor) view returns (bool)",
  "function isValidSignature(bytes32 hash, bytes sig) view returns (bytes4)",
]);

export const multisigAbi = parseAbi([
  "function owners() view returns (address[])",
  "function threshold() view returns (uint256)",
  "function isOwner(address) view returns (bool)",
  "function proposalCount() view returns (uint256)",
  "function getProposal(uint256 id) view returns (address to, uint256 value, bytes data, address proposer, uint256 approvals, bool executed)",
  "function approved(uint256 id, address owner) view returns (bool)",
  "function propose(address to, uint256 value, bytes data) returns (uint256)",
  "function approve(uint256 id)",
  "function revoke(uint256 id)",
  "function execute(uint256 id) returns (bool, bytes)",
  "function addOwner(address owner)",
  "function removeOwner(address owner)",
  "function changeThreshold(uint256 threshold)",
  "event MultisigCreated(address indexed multisig, address indexed creator, address[] owners, uint256 threshold)",
]);

export const multisigFactoryAbi = parseAbi([
  "function create(address[] owners, uint256 threshold, bytes32 salt) returns (address)",
  "function getAddress(address[] owners, uint256 threshold, bytes32 salt) view returns (address)",
  "event MultisigCreated(address indexed multisig, address indexed creator, address[] owners, uint256 threshold)",
]);
