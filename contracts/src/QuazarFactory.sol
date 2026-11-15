// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

/// @notice Deterministic CREATE2 factory for QuazarAccount. The account address depends
///         only on (factory, account init code, verifier, pkSeed, pkRoot, salt), so it can be
///         computed and funded before deployment.
contract QuazarFactory {
    /// @notice Shared leanSPHINCS verifier every account uses.
    address public immutable verifier;
    /// @notice Data contract holding the QuazarAccount init code (runtime = 0x00 | initcode).
    address public immutable codeStore;
    /// @notice keccak256 of the account init code (without constructor arguments).
    bytes32 public immutable initCodeHash;

    event AccountCreated(address indexed account, bytes32 pkSeed, bytes32 pkRoot, uint256 salt);

    error DeployFailed();

    constructor(address verifier_, bytes memory accountInitCode) {
        verifier = verifier_;
        initCodeHash = keccak256(accountInitCode);
        // Data contract: init code that returns 0x00 | accountInitCode as runtime code.
        bytes memory runtime = bytes.concat(hex"00", accountInitCode);
        bytes memory creator = bytes.concat(
            hex"61", bytes2(uint16(runtime.length)), // PUSH2 len
            hex"80600c6000396000f3", // DUP1 PUSH1 0x0c(header len) PUSH1 0 CODECOPY PUSH1 0 RETURN
            runtime
        );
        address store;
        assembly {
            store := create(0, add(creator, 32), mload(creator))
        }
        if (store == address(0)) revert DeployFailed();
        codeStore = store;
    }

    function _initCode(bytes32 pkSeed, bytes32 pkRoot) internal view returns (bytes memory code) {
        address store = codeStore;
        uint256 len = store.code.length - 1;
        code = new bytes(len + 96);
        assembly {
            extcodecopy(store, add(code, 32), 1, len)
        }
        bytes memory args = abi.encode(verifier, pkSeed, pkRoot);
        assembly {
            mcopy(add(add(code, 32), len), add(args, 32), 96)
        }
    }

    function _salt(bytes32 pkSeed, bytes32 pkRoot, uint256 salt) internal pure returns (bytes32) {
        return keccak256(abi.encode(pkSeed, pkRoot, salt));
    }

    /// @notice Address the account for this key and salt has (or will have).
    function getAddress(bytes32 pkSeed, bytes32 pkRoot, uint256 salt) public view returns (address) {
        bytes32 h = keccak256(
            abi.encodePacked(
                bytes1(0xff), address(this), _salt(pkSeed, pkRoot, salt), keccak256(_initCode(pkSeed, pkRoot))
            )
        );
        return address(uint160(uint256(h)));
    }

    /// @notice Deploy the account (or return it if it already exists).
    function createAccount(bytes32 pkSeed, bytes32 pkRoot, uint256 salt) external returns (address account) {
        account = getAddress(pkSeed, pkRoot, salt);
        if (account.code.length > 0) return account;
        bytes memory code = _initCode(pkSeed, pkRoot);
        bytes32 s = _salt(pkSeed, pkRoot, salt);
        assembly {
            account := create2(0, add(code, 32), mload(code), s)
        }
        if (account == address(0)) revert DeployFailed();
        emit AccountCreated(account, pkSeed, pkRoot, salt);
    }
}
