import Foundation
import Darwin

// Stage 2 Task 13 (contract S8; decision S2-D9 A, ruling Q12, review N7; scan X21, X31): the inert broker channel set.
//
// No broker runs in Stage 2, but RunConfiguration's VMChannelSet.validate() (unchanged) needs 33 broker channels in the
// fd 3..35 layout, audited with BrokerBootstrap.auditFacts, and three console channels, the third a read-only non-TTY
// .terminal pipe above fd 35. The launcher therefore creates 33 real pipes and holds both ends of each, plus one inert
// .terminal pipe whose read end is held above fd 35. Nothing reads or writes any of them. The serial input and output
// channels are the real VZ serial pipes, which Task 14 adds.
//
// - broker: the 33 owners, purposes .bootstrap then .relay(n, read), each naming the end the broker's layout fd
//   would hold (fd 3 and even fds read-only, odd fds write-only).
// - facts: 36 rows for fds 0..35, fds 0..2 /dev/null (scan X31).
// - At close each held read end must report FIONREAD == 0 (scan X21): a byte written to an inert pipe, or one never
//   read from the terminal pipe, is then observed as unread, not counted by this code.
// FIONREAD is Darwin's (sys/filio.h `_IOR('f', 127, int)`), not a Linux value. Swift does not import the macro, so it is
// derived here from the SDK's sys/ioccom.h definitions (IOC_OUT 0x40000000, IOCPARM_MASK 0x1fff,
// _IOC(inout, group, num, len)); VsockReceiverTests reads both headers from the selected SDK and recomputes it.
final class InertBrokerChannels: @unchecked Sendable {
    static let FIONREAD = UInt(0x40000000 | ((UInt32(MemoryLayout<Int32>.size) & 0x1fff) << 16) | (UInt32(UInt8(ascii:"f")) << 8) | 127)
    // The lowest descriptor the terminal pipe's held read end may take (VMChannelSet.validate: fd > 35).
    static let terminalFloor:Int32 = 36

    let broker:[OwnedVMChannel], facts:[DescriptorFacts], terminal:OwnedVMChannel
    private let ledger:InertPipeLedger
    private let channelPipes:[ObjectIdentifier:Int]
    private init(broker:[OwnedVMChannel], facts:[DescriptorFacts], terminal:OwnedVMChannel, ledger:InertPipeLedger,
                 channelPipes:[ObjectIdentifier:Int]) {
        self.broker = broker; self.facts = facts; self.terminal = terminal; self.ledger = ledger; self.channelPipes = channelPipes
    }

    static func make(uid:UInt32) throws -> InertBrokerChannels {
        let ledger = InertPipeLedger()
        do {
            var null = stat()
            guard fstatat(AT_FDCWD,"/dev/null",&null,0) == 0 else { throw VMFailure.descriptor }
            var facts = (0...2).map { fd in
                DescriptorFacts(fd:Int32(fd),kind:.null,direction:O_RDWR,uid:null.st_uid,
                                device:UInt64(UInt32(bitPattern:null.st_dev)),inode:null.st_ino,tty:false)
            }
            var broker = [OwnedVMChannel](), channelPipes = [ObjectIdentifier:Int]()
            for slot in 0..<33 {
                let index = try ledger.create(), fd = Int32(slot + 3)
                let readOnly = fd == 3 || fd % 2 == 0
                let fact = try observe(readOnly ? ledger.pipes[index].read : ledger.pipes[index].write,layout:fd,uid:uid)
                guard fact.direction == (readOnly ? O_RDONLY:O_WRONLY) else { throw VMFailure.descriptor }
                facts.append(fact)
                let owner = OwnedVMChannel(purpose:slot == 0 ? .bootstrap:.relay((slot - 1) / 2,fd % 2 == 0),facts:fact,
                                           dispose:{ ledger.retire(index) })
                broker.append(owner); channelPipes[ObjectIdentifier(owner)] = index
            }
            let index = try ledger.create(terminalFloor:terminalFloor)
            let read = ledger.pipes[index].read
            let fact = try observe(read,layout:read,uid:uid)
            guard fact.direction == O_RDONLY, read >= terminalFloor else { throw VMFailure.descriptor }
            let terminal = OwnedVMChannel(purpose:.terminal,facts:fact,dispose:{ ledger.retire(index) })
            channelPipes[ObjectIdentifier(terminal)] = index
            do { try BrokerBootstrap.auditFacts(facts,uid:uid,arguments:[],environment:[:]) } catch { throw VMFailure.descriptor }
            return InertBrokerChannels(broker:broker,facts:facts,terminal:terminal,ledger:ledger,channelPipes:channelPipes)
        } catch {
            ledger.retireAll()
            throw VMFailure.descriptor
        }
    }
    // The facts of one held pipe end, at its layout fd.
    private static func observe(_ fd:Int32, layout:Int32, uid:UInt32) throws -> DescriptorFacts {
        var facts = stat()
        let flags = fcntl(fd,F_GETFL)
        guard fstat(fd,&facts) == 0, flags >= 0, facts.st_mode & S_IFMT == S_IFIFO, facts.st_uid == uid
              else { throw VMFailure.descriptor }
        return DescriptorFacts(fd:layout,kind:.pipe,direction:flags & O_ACCMODE,uid:facts.st_uid,
                               device:UInt64(UInt32(bitPattern:facts.st_dev)),inode:facts.st_ino,tty:isatty(fd) != 0)
    }

    // The bytes waiting in CHANNEL's pipe now (FIONREAD on its held read end): what was written and never read.
    func bytesWritten(_ channel:OwnedVMChannel) -> Int {
        guard let index = channelPipes[ObjectIdentifier(channel)] else { return -1 }
        return ledger.pending(index)
    }
    // The bytes waiting in every held pipe now; a failed observation is a descriptor failure.
    func pendingBytes() throws -> Int {
        var total = 0
        for index in ledger.pipes.indices {
            let count = ledger.pending(index)
            guard count >= 0 else { throw VMFailure.descriptor }
            total += count
        }
        return total
    }
    // At close: the unread bytes FIONREAD reported on each held read end (or a failed observation, counted as 1), and
    // how many pipes were closed. The run's stop requires 0 unread.
    var unreadAtClose:Int { ledger.unread }
    var retiredPipes:Int { ledger.retired }
    var pipeDescriptors:[(read:Int32,write:Int32)] { ledger.pipes.map { ($0.read,$0.write) } }
    var terminalDescriptors:(read:Int32,write:Int32) { let pipe = ledger.pipes[ledger.pipes.count - 1]; return (pipe.read,pipe.write) }
}

// Both ends of each inert pipe, held until its owner closes; each close first observes FIONREAD on the read end.
private final class InertPipeLedger: @unchecked Sendable {
    private let lock = NSLock()
    private(set) var pipes:[(read:Int32,write:Int32)] = []
    private var closed = Set<Int>(), _unread = 0
    var unread:Int { lock.withLock { _unread } }
    var retired:Int { lock.withLock { closed.count } }
    // A new pipe, both ends close-on-exec (the launcher's children never inherit them); with TERMINALFLOOR, its read end
    // is moved to a descriptor at or above it.
    func create(terminalFloor:Int32? = nil) throws -> Int {
        var ends:[Int32] = [0,0]
        guard pipe(&ends) == 0 else { throw VMFailure.descriptor }
        var read = ends[0]
        if let terminalFloor {
            let moved = fcntl(read,F_DUPFD_CLOEXEC,terminalFloor)
            _ = Darwin.close(read)
            guard moved >= 0 else { _ = Darwin.close(ends[1]); throw VMFailure.descriptor }
            read = moved
        }
        guard fcntl(read,F_SETFD,FD_CLOEXEC) == 0, fcntl(ends[1],F_SETFD,FD_CLOEXEC) == 0 else {
            _ = Darwin.close(read); _ = Darwin.close(ends[1]); throw VMFailure.descriptor
        }
        return lock.withLock { pipes.append((read,ends[1])); return pipes.count - 1 }
    }
    func pending(_ index:Int) -> Int {
        lock.withLock {
            guard pipes.indices.contains(index), !closed.contains(index) else { return -1 }
            var count:Int32 = -1
            let result = withUnsafeMutablePointer(to:&count) { ioctl(pipes[index].read,InertBrokerChannels.FIONREAD,$0) }
            return result == 0 && count >= 0 ? Int(count) : -1
        }
    }
    func retire(_ index:Int) {
        let pending = pending(index)
        lock.withLock {
            guard pipes.indices.contains(index), closed.insert(index).inserted else { return }
            _unread += pending == 0 ? 0 : max(1,pending)
            _ = Darwin.close(pipes[index].read); _ = Darwin.close(pipes[index].write)
        }
    }
    func retireAll() { for index in lock.withLock({ Array(pipes.indices) }) { retire(index) } }
}
