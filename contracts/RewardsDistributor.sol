// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Ownable} from "solady/auth/Ownable.sol";
import {SafeTransferLib} from "solady/utils/SafeTransferLib.sol";
import {ReentrancyGuardTransient as ReentrancyGuard} from "solady/utils/ReentrancyGuardTransient.sol";
import {MerkleProofLib} from "solady/utils/MerkleProofLib.sol";
import {SafeCastLib} from "solady/utils/SafeCastLib.sol";

/// @notice Merkle-claim distributor for the Epsilon referral program.
/// Single token (USDG), generic distribution rounds ("epochs"): the weekly
/// settlement and event programs (seasons, competitions, jackpots) all reduce
/// to a root with an off-chain-assigned `epochId` and a `kind` discriminator.
/// Multiple rounds can be open concurrently; `claimMany` spans them all.
///
/// Leaf layout (MUST match platform-go/cmd/platform/merkle.go):
///   leaf = keccak256(abi.encode(uint256 epochId, address account,
///                               uint8 kind, uint256 usdgAmount))
/// Pair hashing is commutative/sorted (OpenZeppelin/solady MerkleProof-compatible).
///
/// `kind` is opaque to the contract: 0 = referrerShare, 1 = seasonPot,
/// 2 = jackpot, 3+ reserved. It exists so events are self-describing.
///
/// Anyone may execute a claim, but funds ALWAYS go to the leaf's account
/// (sponsored claims for embedded-wallet users).
contract RewardsDistributor is Ownable, ReentrancyGuard {
    using SafeTransferLib for address;

    error NotRootPoster();
    error InvalidRoot();
    error InvalidDeadline();
    error RootAlreadyClaimable();
    error RootNotVoidable();
    error RootNotPosted();
    error NotYetClaimable();
    error ClaimWindowClosed();
    error ClaimWindowStillOpen();
    error NoClaimDeadline();
    error AlreadyClaimed();
    error InvalidProof();
    error ZeroAddress();
    error ContractPaused();

    struct Epoch {
        bytes32 merkleRoot;
        uint64 postedAt;
        uint64 claimDeadline; // 0 = no deadline
        /// @dev Snapshot of `postedAt + rootDelay` taken at postRoot time. All
        /// claimability / voidability / replacement checks compare against THIS,
        /// never against the live `rootDelay`, so mutating `rootDelay` can never
        /// retroactively re-open (or accelerate) an already-posted epoch.
        uint64 claimableAt;
    }

    struct ClaimInput {
        uint256 epochId;
        address account;
        uint8 kind;
        uint256 usdgAmount;
        bytes32[] proof;
    }

    /// @notice The single payout token (chain-canonical stable, e.g. USDG on 4663).
    address public immutable USDG;

    mapping(uint256 epochId => Epoch) public epochs;
    mapping(uint256 epochId => mapping(bytes32 leaf => bool)) public claimed;

    /// @notice Platform ops key allowed to post roots (rotatable).
    address public rootPoster;
    /// @notice Timelock before a posted root becomes claimable (disputes window).
    /// @dev Applies to FUTURE postings only: each epoch snapshots
    /// `claimableAt = postedAt + rootDelay` at postRoot time (see Epoch struct).
    uint256 public rootDelay;
    /// @notice Where expired unclaimed funds are recovered to (FeeVault or treasury).
    address public recoveryAddress;
    bool private _paused;

    event RootPosted(uint256 indexed epochId, bytes32 root, uint64 postedAt, uint64 claimDeadline);
    event RootVoided(uint256 indexed epochId);
    event Claimed(uint256 indexed epochId, address indexed account, uint8 kind, uint256 usdgAmount);
    event ExpiredRecovered(uint256 indexed epochId, uint256 usdgAmount);
    event RootPosterSet(address indexed poster);
    event RootDelaySet(uint256 delay);
    event RecoveryAddressSet(address indexed recovery);
    event Paused(address account);
    event Unpaused(address account);

    modifier whenNotPaused() {
        if (_paused) revert ContractPaused();
        _;
    }

    modifier onlyRootPoster() {
        if (msg.sender != rootPoster) revert NotRootPoster();
        _;
    }

    constructor(address usdg, address _rootPoster, uint256 _rootDelay, address _recoveryAddress) {
        if (usdg == address(0)) revert ZeroAddress();
        _initializeOwner(msg.sender);
        USDG = usdg;
        rootPoster = _rootPoster;
        rootDelay = _rootDelay;
        recoveryAddress = _recoveryAddress;
    }

    // ============================================================
    // ROOT LIFECYCLE
    // ============================================================

    /// @notice Post (or, within the delay window, correct) an epoch root.
    /// Once the delay has elapsed the root is claimable and immutable forever.
    /// @param claimDeadline 0 = no deadline; otherwise must leave a claim window
    ///        open after the root becomes claimable.
    function postRoot(uint256 epochId, bytes32 root, uint64 claimDeadline) external onlyRootPoster {
        if (root == bytes32(0)) revert InvalidRoot();
        Epoch storage e = epochs[epochId];
        // Finality is judged against the claimableAt SNAPSHOT taken when the
        // existing root was posted — not the live rootDelay — so a later
        // setRootDelay can never re-open a finalized epoch for replacement.
        if (e.merkleRoot != bytes32(0) && block.timestamp >= e.claimableAt) {
            revert RootAlreadyClaimable();
        }
        // A replacement within the window gets a FRESH dispute window.
        uint64 claimableAt = SafeCastLib.toUint64(block.timestamp + rootDelay);
        if (claimDeadline != 0 && claimDeadline <= claimableAt) revert InvalidDeadline();
        e.merkleRoot = root;
        e.postedAt = uint64(block.timestamp);
        e.claimDeadline = claimDeadline;
        e.claimableAt = claimableAt;
        emit RootPosted(epochId, root, uint64(block.timestamp), claimDeadline);
    }

    /// @notice Recovery path for a bad settlement run: void a root before it
    /// becomes claimable. After the delay window the root is immutable.
    function voidRoot(uint256 epochId) external onlyOwner {
        Epoch storage e = epochs[epochId];
        if (e.merkleRoot == bytes32(0)) revert RootNotPosted();
        if (block.timestamp >= e.claimableAt) revert RootNotVoidable();
        delete epochs[epochId];
        emit RootVoided(epochId);
    }

    // ============================================================
    // CLAIMS
    // ============================================================

    function claim(uint256 epochId, address account, uint8 kind, uint256 usdgAmount, bytes32[] calldata proof)
        external
        nonReentrant
        whenNotPaused
    {
        _claim(epochId, account, kind, usdgAmount, proof);
    }

    /// @notice Batch claim across epochs and kinds (one root per entry).
    function claimMany(ClaimInput[] calldata inputs) external nonReentrant whenNotPaused {
        uint256 n = inputs.length;
        for (uint256 i; i < n;) {
            _claim(inputs[i].epochId, inputs[i].account, inputs[i].kind, inputs[i].usdgAmount, inputs[i].proof);
            unchecked { ++i; }
        }
    }

    function _claim(uint256 epochId, address account, uint8 kind, uint256 usdgAmount, bytes32[] calldata proof)
        private
    {
        Epoch storage e = epochs[epochId];
        bytes32 root = e.merkleRoot;
        if (root == bytes32(0)) revert RootNotPosted();
        if (block.timestamp < e.claimableAt) revert NotYetClaimable();
        uint64 deadline = e.claimDeadline;
        if (deadline != 0 && block.timestamp > deadline) revert ClaimWindowClosed();

        bytes32 leaf = keccak256(abi.encode(epochId, account, kind, usdgAmount));
        if (claimed[epochId][leaf]) revert AlreadyClaimed();
        if (!MerkleProofLib.verifyCalldata(proof, root, leaf)) revert InvalidProof();

        claimed[epochId][leaf] = true;
        if (usdgAmount > 0) USDG.safeTransfer(account, usdgAmount);
        emit Claimed(epochId, account, kind, usdgAmount);
    }

    // ============================================================
    // EXPIRY RECOVERY
    // ============================================================

    /// @notice After an epoch's claim deadline, send the unclaimed remainder
    /// (accounted off-chain) back to the recovery address (FeeVault/treasury).
    function recoverExpired(uint256 epochId, uint256 usdgAmount) external onlyOwner nonReentrant {
        Epoch storage e = epochs[epochId];
        if (e.merkleRoot == bytes32(0)) revert RootNotPosted();
        uint64 deadline = e.claimDeadline;
        if (deadline == 0) revert NoClaimDeadline();
        if (block.timestamp <= deadline) revert ClaimWindowStillOpen();
        if (recoveryAddress == address(0)) revert ZeroAddress();
        USDG.safeTransfer(recoveryAddress, usdgAmount);
        emit ExpiredRecovered(epochId, usdgAmount);
    }

    // ============================================================
    // ADMIN
    // ============================================================

    function setRootPoster(address poster) external onlyOwner {
        if (poster == address(0)) revert ZeroAddress();
        rootPoster = poster;
        emit RootPosterSet(poster);
    }

    /// @notice Set the dispute window for FUTURE root postings. Already-posted
    /// epochs keep the `claimableAt` snapshotted when their root was posted:
    /// raising the delay cannot re-open a finalized epoch for void/replacement,
    /// and lowering it cannot accelerate an epoch's claimability.
    function setRootDelay(uint256 delay) external onlyOwner {
        rootDelay = delay;
        emit RootDelaySet(delay);
    }

    function setRecoveryAddress(address recovery) external onlyOwner {
        if (recovery == address(0)) revert ZeroAddress();
        recoveryAddress = recovery;
        emit RecoveryAddressSet(recovery);
    }

    function pause() external onlyOwner {
        _paused = true;
        emit Paused(msg.sender);
    }

    function unpause() external onlyOwner {
        _paused = false;
        emit Unpaused(msg.sender);
    }

    function isPaused() external view returns (bool) {
        return _paused;
    }
}
