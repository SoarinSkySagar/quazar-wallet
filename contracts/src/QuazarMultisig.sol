// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

/// @title QuazarMultisig: M-of-N wallet with on-chain approvals
/// @notice Owners are addresses: a QuazarAccount (post-quantum, leanSPHINCS-signed frame txs), an EOA
///         or another contract. Every action is an on-chain call from an owner, so a Quazar
///         owner approves with one leanSPHINCS-verified frame transaction (fits the 300k verify cap);
///         no signature aggregation is needed.
///
///         Flow: an owner `propose`s (to, value, data) — counting as their approval — other
///         owners `approve` (or `revoke`), and once `threshold` approvals exist any owner
///         `execute`s it. Owner / threshold changes are proposals that call this contract.
contract QuazarMultisig {
    struct Proposal {
        address to;
        uint256 value;
        bytes data;
        address proposer;
        uint64 approvals;
        bool executed;
    }

    address[] private _owners;
    mapping(address => bool) public isOwner;
    uint256 public threshold;
    Proposal[] private _proposals;
    mapping(uint256 => mapping(address => bool)) public approved;

    event Deposit(address indexed from, uint256 value);
    event Proposed(uint256 indexed id, address indexed proposer, address to, uint256 value, bytes data);
    event Approved(uint256 indexed id, address indexed owner, uint256 approvals);
    event Revoked(uint256 indexed id, address indexed owner, uint256 approvals);
    event Executed(uint256 indexed id, bool success, bytes result);
    event OwnerAdded(address indexed owner);
    event OwnerRemoved(address indexed owner);
    event ThresholdChanged(uint256 threshold);

    error NotOwner();
    error NotSelf();
    error BadThreshold();
    error BadOwner();
    error UnknownProposal();
    error AlreadyExecuted();
    error AlreadyApproved();
    error NotApproved();
    error NotEnoughApprovals();

    modifier onlyOwner() {
        if (!isOwner[msg.sender]) revert NotOwner();
        _;
    }

    /// @dev owner management only through an executed proposal
    modifier onlySelf() {
        if (msg.sender != address(this)) revert NotSelf();
        _;
    }

    constructor(address[] memory owners_, uint256 threshold_) {
        for (uint256 i; i < owners_.length; i++) {
            _addOwner(owners_[i]);
        }
        _setThreshold(threshold_);
    }

    receive() external payable {
        emit Deposit(msg.sender, msg.value);
    }

    // ---------------------------------------------------------------- proposals

    function propose(address to, uint256 value, bytes calldata data) external onlyOwner returns (uint256 id) {
        id = _proposals.length;
        _proposals.push(Proposal({to: to, value: value, data: data, proposer: msg.sender, approvals: 0, executed: false}));
        emit Proposed(id, msg.sender, to, value, data);
        _approve(id);
    }

    function approve(uint256 id) external onlyOwner {
        _approve(id);
    }

    function revoke(uint256 id) external onlyOwner {
        Proposal storage p = _live(id);
        if (!approved[id][msg.sender]) revert NotApproved();
        approved[id][msg.sender] = false;
        p.approvals -= 1;
        emit Revoked(id, msg.sender, p.approvals);
    }

    /// @notice Run a proposal that has `threshold` approvals. Approvals of removed owners don't count.
    function execute(uint256 id) external onlyOwner returns (bool success, bytes memory result) {
        Proposal storage p = _live(id);
        if (_countApprovals(id) < threshold) revert NotEnoughApprovals();
        p.executed = true;
        (success, result) = p.to.call{value: p.value}(p.data);
        if (!success) {
            p.executed = false; // a failed call can be retried
            assembly {
                revert(add(result, 32), mload(result))
            }
        }
        emit Executed(id, success, result);
    }

    // ---------------------------------------------------------------- owners (via proposals)

    function addOwner(address owner) external onlySelf {
        _addOwner(owner);
    }

    function removeOwner(address owner) external onlySelf {
        if (!isOwner[owner]) revert BadOwner();
        isOwner[owner] = false;
        for (uint256 i; i < _owners.length; i++) {
            if (_owners[i] == owner) {
                _owners[i] = _owners[_owners.length - 1];
                _owners.pop();
                break;
            }
        }
        emit OwnerRemoved(owner);
        if (threshold > _owners.length) _setThreshold(_owners.length);
    }

    function changeThreshold(uint256 threshold_) external onlySelf {
        _setThreshold(threshold_);
    }

    // ---------------------------------------------------------------- views

    function owners() external view returns (address[] memory) {
        return _owners;
    }

    function proposalCount() external view returns (uint256) {
        return _proposals.length;
    }

    function getProposal(uint256 id)
        external
        view
        returns (address to, uint256 value, bytes memory data, address proposer, uint256 approvals, bool executed)
    {
        if (id >= _proposals.length) revert UnknownProposal();
        Proposal storage p = _proposals[id];
        return (p.to, p.value, p.data, p.proposer, _countApprovals(id), p.executed);
    }

    // ---------------------------------------------------------------- internals

    function _live(uint256 id) internal view returns (Proposal storage p) {
        if (id >= _proposals.length) revert UnknownProposal();
        p = _proposals[id];
        if (p.executed) revert AlreadyExecuted();
    }

    function _approve(uint256 id) internal {
        Proposal storage p = _live(id);
        if (approved[id][msg.sender]) revert AlreadyApproved();
        approved[id][msg.sender] = true;
        p.approvals += 1;
        emit Approved(id, msg.sender, p.approvals);
    }

    /// approvals from current owners only
    function _countApprovals(uint256 id) internal view returns (uint256 n) {
        for (uint256 i; i < _owners.length; i++) {
            if (approved[id][_owners[i]]) n++;
        }
    }

    function _addOwner(address owner) internal {
        if (owner == address(0) || owner == address(this) || isOwner[owner]) revert BadOwner();
        isOwner[owner] = true;
        _owners.push(owner);
        emit OwnerAdded(owner);
    }

    function _setThreshold(uint256 t) internal {
        if (t == 0 || t > _owners.length) revert BadThreshold();
        threshold = t;
        emit ThresholdChanged(t);
    }
}

/// @notice Deploys QuazarMultisig wallets at CREATE2 addresses.
contract QuazarMultisigFactory {
    event MultisigCreated(address indexed multisig, address indexed creator, address[] owners, uint256 threshold);

    function create(address[] calldata owners, uint256 threshold, bytes32 salt) external returns (address m) {
        m = address(new QuazarMultisig{salt: keccak256(abi.encode(owners, threshold, salt))}(owners, threshold));
        emit MultisigCreated(m, msg.sender, owners, threshold);
    }

    function getAddress(address[] calldata owners, uint256 threshold, bytes32 salt) external view returns (address) {
        bytes32 h = keccak256(
            abi.encodePacked(
                bytes1(0xff),
                address(this),
                keccak256(abi.encode(owners, threshold, salt)),
                keccak256(abi.encodePacked(type(QuazarMultisig).creationCode, abi.encode(owners, threshold)))
            )
        );
        return address(uint160(uint256(h)));
    }
}
