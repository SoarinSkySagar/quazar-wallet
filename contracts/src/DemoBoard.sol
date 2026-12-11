// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

/// @title DemoBoard: a guestbook and a counter for the demo dApp
/// @notice Lets the demo site show real contract calls from a Quazar account: `post` writes a
///         note, `bump` counts, and both can ride in one batched (EIP-5792) transaction.
///         Devnet only; there is no access control.
contract DemoBoard {
    struct Note {
        address author;
        uint64 time;
        string text;
    }

    Note[] public notes;
    mapping(address => uint256) public bumps;
    uint256 public totalBumps;

    event Posted(address indexed author, uint256 indexed id, string text);
    event Bumped(address indexed who, uint256 total);

    function post(string calldata text) external returns (uint256 id) {
        require(bytes(text).length > 0 && bytes(text).length <= 140, "1 to 140 bytes");
        id = notes.length;
        notes.push(Note(msg.sender, uint64(block.timestamp), text));
        emit Posted(msg.sender, id, text);
    }

    function bump() external {
        bumps[msg.sender]++;
        emit Bumped(msg.sender, ++totalBumps);
    }

    function noteCount() external view returns (uint256) {
        return notes.length;
    }
}
