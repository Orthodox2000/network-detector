import React, { useState, useRef, useCallback } from 'react';
import { Shield, AlertTriangle, Upload, X, CheckCircle } from 'lucide-react';
import Papa from 'papaparse';

interface PacketData {
  timestamp: string;
  sourceIP: string;
  destinationIP: string;
  protocol: string;
  port: number;
  length: number;
  info: string;
  isThreat?: boolean;
  threatType?: string;
}

interface Alert {
  id: number;
  type: string;
  source: string;
  timestamp: string;
  packetDetails: PacketData;
}

// Threat detection rules
const detectThreats = (packet: any): { isThreat: boolean; threatType?: string } => {
  const info = packet.info?.toLowerCase() || '';
  const length = parseInt(packet.length) || 0;
  const protocol = packet.protocol?.toLowerCase() || '';

  if (length > 1500) {
    return { isThreat: true, threatType: 'Possible DDoS Attack (Large Packet)' };
  }
  if (info.includes('syn') && info.includes('scan')) {
    return { isThreat: true, threatType: 'Port Scan Detected' };
  }
  if (protocol === 'tcp' && info.includes('reset')) {
    return { isThreat: true, threatType: 'TCP Reset Attack' };
  }
  if (info.includes('malform') || info.includes('malicious')) {
    return { isThreat: true, threatType: 'Malformed Packet' };
  }
  if (protocol === 'http' && (info.includes('sql') || info.includes('select') || info.includes('union') || info.includes('insert'))) {
    return { isThreat: true, threatType: 'Possible SQL Injection' };
  }
  return { isThreat: false };
};

function PacketDetailsModal({ packet, onClose }: { packet: PacketData; onClose: () => void }) {
  if (!packet) return null;

  const riskAnalysis = [
    { title: 'Large Packet Size', risk: packet.length > 1500 ? 'High' : 'Low', 
      description: packet.length > 1500 ? 'Unusually large packet size could indicate DDoS attack' : 'Normal packet size' },
    { title: 'Protocol Security', risk: packet.protocol === 'HTTP' ? 'Medium' : 'Low',
      description: packet.protocol === 'HTTP' ? 'Unencrypted protocol, vulnerable to MITM attacks' : 'Protocol security adequate' },
    { title: 'Port Analysis', 
      risk: [20, 21, 22, 23, 25, 53, 80, 443, 3306, 3389].includes(packet.port) ? 'Medium' : 'Low',
      description: 'Common port - potential target for attacks' },
  ];

  return (
    <div className="fixed inset-0 bg-black bg-opacity-50 flex items-center justify-center p-4 z-50">
      <div className="bg-white rounded-lg shadow-xl max-w-2xl w-full max-h-[90vh] overflow-y-auto">
        <div className="p-6">
          {/* Close Button */}
          <div className="flex justify-between items-center mb-6">
            <h2 className="text-2xl font-bold text-gray-800">Packet Details</h2>
            <button onClick={onClose} className="text-gray-500 hover:text-gray-700">
              <X className="w-6 h-6" />
            </button>
          </div>
          
          {/* Basic Info */}
          <div className="space-y-6">
            <h3 className="text-lg font-semibold mb-3 text-gray-700">Basic Information</h3>
            <div className="grid grid-cols-2 gap-4">
              <div>
                <p className="text-sm font-medium text-gray-500">Timestamp</p>
                <p className="text-gray-900">{new Date(packet.timestamp).toLocaleString()}</p>
              </div>
              <div>
                <p className="text-sm font-medium text-gray-500">Protocol</p>
                <p className="text-gray-900">{packet.protocol}</p>
              </div>
              <div>
                <p className="text-sm font-medium text-gray-500">Source IP</p>
                <p className="text-gray-900">{packet.sourceIP}</p>
              </div>
              <div>
                <p className="text-sm font-medium text-gray-500">Destination IP</p>
                <p className="text-gray-900">{packet.destinationIP}</p>
              </div>
              <div>
                <p className="text-sm font-medium text-gray-500">Port</p>
                <p className="text-gray-900">{packet.port}</p>
              </div>
              <div>
                <p className="text-sm font-medium text-gray-500">Packet Length</p>
                <p className="text-gray-900">{packet.length} bytes</p>
              </div>
            </div>
          </div>

          {/* Threat Info */}
          <div>
            <h3 className="text-lg font-semibold mb-3 text-gray-700">Threat Analysis</h3>
            <div className="bg-gray-50 rounded-lg p-4">
              <div className="flex items-center mb-3">
                {packet.isThreat ? (
                  <AlertTriangle className="w-5 h-5 text-red-500 mr-2" />
                ) : (
                  <CheckCircle className="w-5 h-5 text-green-500 mr-2" />
                )}
                <span className={`font-semibold ${packet.isThreat ? 'text-red-700' : 'text-green-700'}`}>
                  {packet.isThreat ? packet.threatType : 'No Immediate Threats Detected'}
                </span>
              </div>
              <p className="text-sm text-gray-600">{packet.info || 'No additional information available'}</p>
            </div>
          </div>

          {/* Risk Assessment */}
          <div>
            <h3 className="text-lg font-semibold mb-3 text-gray-700">Risk Assessment</h3>
            <div className="space-y-3">
              {riskAnalysis.map((analysis, index) => (
                <div key={index} className="bg-gray-50 rounded-lg p-4">
                  <div className="flex items-center justify-between mb-2">
                    <span className="font-medium text-gray-700">{analysis.title}</span>
                    <span className={`px-3 py-1 rounded-full text-sm font-medium ${
                      analysis.risk === 'High' ? 'bg-red-100 text-red-800' :
                      analysis.risk === 'Medium' ? 'bg-yellow-100 text-yellow-800' :
                      'bg-green-100 text-green-800'
                    }`}>
                      {analysis.risk} Risk
                    </span>
                  </div>
                  <p className="text-sm text-gray-600">{analysis.description}</p>
                </div>
              ))}
            </div>
          </div>
        </div> {/* End of content */}
      </div>
    </div>
  );
}

function App() {
  const [mode, setMode] = useState<'simulation' | 'file'>('simulation');
  const [simulationPackets, setSimulationPackets] = useState<PacketData[]>([]);
  const [filePackets, setFilePackets] = useState<PacketData[]>([]);
  const [alerts, setAlerts] = useState<Alert[]>([]);
  const [stats, setStats] = useState({ totalPackets: 0, threats: 0, normalTraffic: 0 });
  const [fileUploaded, setFileUploaded] = useState(false);
  const [selectedPacket, setSelectedPacket] = useState<PacketData | null>(null);
  const simulationIntervalRef = useRef<NodeJS.Timeout | null>(null);
  const fileProcessingRef = useRef<{ index: number; packets: PacketData[] } | null>(null);

  // Start simulation
  const startSimulation = useCallback(() => {
    // Clear previous
    stopSimulation();

    const generatedPackets: PacketData[] = [];
    let count = 0;
    simulationIntervalRef.current = setInterval(() => {
      if (count >= 50) {
        stopSimulation();
        return;
      }
      const packet = generateSimulatedPacket();
      generatedPackets.push(packet);
      setSimulationPackets([...generatedPackets]);

      // Check threat for alert
      if (packet.isThreat) {
        setAlerts(prev => [
          ...prev,
          {
            id: Date.now() + Math.random(),
            type: packet.threatType || '',
            source: packet.sourceIP,
            timestamp: packet.timestamp,
            packetDetails: packet,
          },
        ]);
        setStats(prev => ({ ...prev, threats: prev.threats + 1 }));
      }
      count++;
      setStats(prev => ({ ...prev, totalPackets: prev.totalPackets + 1, normalTraffic: prev.normalTraffic + 1 }));
    }, 500);
  }, []);

  const stopSimulation = () => {
    if (simulationIntervalRef.current) {
      clearInterval(simulationIntervalRef.current);
      simulationIntervalRef.current = null;
    }
  };

  // Generate simulated packet
  const generateSimulatedPacket = (): PacketData => {
    const protocols = ['TCP', 'UDP', 'HTTP', 'HTTPS'];
    const protocol = protocols[Math.floor(Math.random() * protocols.length)];
    const length = Math.floor(Math.random() * 2000); // up to 2000 bytes
    const threatChance = Math.random();

    const packet: PacketData = {
      timestamp: new Date().toISOString(),
      sourceIP: `192.168.${Math.floor(Math.random() * 255)}.${Math.floor(Math.random() * 255)}`,
      destinationIP: `10.0.${Math.floor(Math.random() * 255)}.${Math.floor(Math.random() * 255)}`,
      protocol,
      port: Math.random() > 0.5 ? 80 : Math.floor(Math.random() * 65535),
      length,
      info: protocol === 'TCP' ? 'SYN scan' : 'Normal traffic',
    };

    const threatAnalysis = detectThreats(packet);
    return { ...packet, ...threatAnalysis };
  };

  // Handle file upload
  const handleFileUpload = useCallback((event: React.ChangeEvent<HTMLInputElement>) => {
    stopSimulation(); // stop any simulation
    const file = event.target.files?.[0];
    if (!file) return;

    Papa.parse(file, {
      complete: (results) => {
        const packets: PacketData[] = results.data
          .slice(1) // skip header if present
          .map((row: any) => {
            const packet = {
              timestamp: row[0] || new Date().toISOString(),
              sourceIP: row[2] || 'unknown',
              destinationIP: row[3] || 'unknown',
              protocol: row[4] || 'unknown',
              port: parseInt(row[5]) || 0,
              length: parseInt(row[6]) || 0,
              info: row[7] || '',
            };
            const threatAnalysis = detectThreats(packet);
            return { ...packet, ...threatAnalysis };
          })
          .filter((p: PacketData) => p.sourceIP !== 'unknown');

        // Reset existing data before setting new
        setFilePackets([]);
        setAlerts([]);
        setStats({ totalPackets: 0, threats: 0, normalTraffic: 0 });

        // Set the packets
        setFilePackets(packets);

        // Reset processing index
        startFileProcessing(packets);
      },
      header: false,
      skipEmptyLines: true,
    });
  }, []);

  const startFileProcessing = (packets: PacketData[]) => {
    stopFileProcessing();
    // Initialize index to 0
    fileProcessingRef.current = { index: 0, packets };
    processNextPacket();
  };

  const processNextPacket = () => {
    if (!fileProcessingRef.current) return;
    const { index, packets } = fileProcessingRef.current;

    if (index >= packets.length) {
      stopFileProcessing();
      return;
    }

    const packet = packets[index];

    // Add current packet to display
    setFilePackets(prev => [...prev, packet]);

    // Update stats
    setStats(prev => ({
      ...prev,
      totalPackets: prev.totalPackets + 1,
      threats: prev.threats + (packet.isThreat ? 1 : 0),
      normalTraffic: prev.normalTraffic + (packet.isThreat ? 0 : 1),
    }));

    // Generate alert if threat
    if (packet.isThreat) {
      setAlerts(prev => [
        ...prev,
        {
          id: Date.now() + Math.random(),
          type: packet.threatType || '',
          source: packet.sourceIP,
          timestamp: packet.timestamp,
          packetDetails: packet,
        },
      ]);
    }

    // Increment index
    fileProcessingRef.current.index += 1;

    // Schedule next packet
    setTimeout(() => {
      processNextPacket();
    }, 0.5);
  };

  const stopFileProcessing = () => {
    if (fileProcessingRef.current) {
      fileProcessingRef.current = null;
    }
  };

  // Handle mode switch
  const handleModeSwitch = (newMode: 'simulation' | 'file') => {
    setMode(newMode);
    if (newMode === 'simulation') {
      stopFileProcessing();
      startSimulation();
    } else {
      stopSimulation();
      // wait for user to upload file
    }
  };

  return (
    <div className="min-h-screen bg-gray-100">
      {/* Header */}
      <nav className="bg-indigo-600 text-white p-4 flex justify-center items-center space-x-4">
        <Shield className="w-8 h-8 mr-2" />
        <h1 className="text-2xl font-bold">Network Intrusion Detection System</h1>
        {/* Mode toggle buttons */}
        <div className="ml-8 flex space-x-2">
          <button
            className={`px-3 py-1 rounded ${mode === 'simulation' ? 'bg-green-200' : 'bg-gray-200'}`}
            onClick={() => handleModeSwitch('simulation')}
          >
            Simulation Mode
          </button>
          <button
            className={`px-3 py-1 rounded ${mode === 'file' ? 'bg-green-200' : 'bg-gray-200'}`}
            onClick={() => handleModeSwitch('file')}
          >
            File Mode
          </button>
        </div>
      </nav>

      {/* Main Content */}
      <main className="container mx-auto p-4">
        {/* File Upload */}
        {mode === 'file' && (
          <div className="bg-white rounded-lg shadow p-6 mb-6">
            <div className="flex items-center mb-4">
              <Upload className="w-6 h-6 text-indigo-500 mr-2" />
              <h2 className="text-xl font-semibold text-gray-800">Upload CSV captured by Wireshark</h2>
            </div>
            <div className="flex items-center space-x-4">
              <input
                type="file"
                accept=".csv"
                onChange={handleFileUpload}
                className="block w-full text-sm text-gray-500 file:mr-4 file:py-2 file:px-4 file:rounded-full file:border-0 file:text-sm file:font-semibold file:bg-indigo-50 file:text-indigo-700 hover:file:bg-indigo-100"
              />
              {fileUploaded && (
                <button
                  onClick={() => {
                    setFileUploaded(false);
                    setFilePackets([]);
                    setAlerts([]);
                    setStats({ totalPackets: 0, threats: 0, normalTraffic: 0 });
                    stopFileProcessing();
                  }}
                  className="px-4 py-2 rounded-full text-sm font-semibold bg-yellow-50 text-yellow-700 hover:bg-yellow-100"
                >
                  Clear Data
                </button>
              )}
            </div>
          </div>
        )}

        {/* Simulation Controls */}
        {mode === 'simulation' && (
          <div className="mb-4 flex space-x-4">
            <button
              className="px-4 py-2 bg-indigo-500 text-white rounded hover:bg-indigo-600"
              onClick={startSimulation}
            >
              Start Simulation
            </button>
            <button
              className="px-4 py-2 bg-gray-300 rounded hover:bg-gray-400"
              onClick={stopSimulation}
            >
              Stop Simulation
            </button>
          </div>
        )}

        {/* Dashboard Stats */}
        <div className="grid grid-cols-1 md:grid-cols-3 gap-4 mb-6">
          <div className="bg-white rounded-lg shadow p-6">
            <div className="flex items-center">
              <div className="w-6 h-6 bg-blue-500 rounded-full mr-2"></div>
              <h2 className="text-xl font-semibold text-gray-800">Total Packets</h2>
            </div>
            <p className="text-3xl font-bold mt-2">{stats.totalPackets}</p>
          </div>
          <div className="bg-white rounded-lg shadow p-6">
            <div className="flex items-center">
              <div className="w-6 h-6 bg-red-500 rounded-full mr-2"></div>
              <h2 className="text-xl font-semibold text-gray-800">Threats Detected</h2>
            </div>
            <p className="text-3xl font-bold mt-2">{stats.threats}</p>
          </div>
          <div className="bg-white rounded-lg shadow p-6">
            <div className="flex items-center">
              <div className="w-6 h-6 bg-green-500 rounded-full mr-2"></div>
              <h2 className="text-xl font-semibold text-gray-800">Normal Traffic</h2>
            </div>
            <p className="text-3xl font-bold mt-2">{stats.normalTraffic}</p>
          </div>
        </div>

        {/* Traffic Log & Alerts */}
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
          {/* Traffic Log */}
          <div className="bg-white rounded-lg shadow p-6">
            <div className="flex items-center mb-4">
              <div className="w-6 h-6 bg-blue-500 rounded-full mr-2"></div>
              <h2 className="text-xl font-semibold text-gray-800">Traffic Log</h2>
            </div>
            <div className="overflow-x-auto max-h-96">
              <table className="min-w-full table-auto">
                <thead>
                  <tr className="bg-gray-50">
                    <th className="px-2 py-1 text-left text-sm">Time</th>
                    <th className="px-2 py-1 text-left text-sm">Source IP</th>
                    <th className="px-2 py-1 text-left text-sm">Protocol</th>
                    <th className="px-2 py-1 text-left text-sm">Port</th>
                    <th className="px-2 py-1 text-left text-sm">Status</th>
                  </tr>
                </thead>
                <tbody>
                  {(mode === 'simulation' ? simulationPackets : filePackets).map((log, index) => (
                    <tr
                      key={index}
                      className={`border-t ${log.isThreat ? 'bg-red-50 border-red-300' : ''}`}
                    >
                      <td className="px-2 py-1">{new Date(log.timestamp).toLocaleTimeString()}</td>
                      <td className="px-2 py-1">{log.sourceIP}</td>
                      <td className="px-2 py-1">{log.protocol}</td>
                      <td className="px-2 py-1">{log.port}</td>
                      <td className="px-2 py-1">
                        {log.isThreat ? (
                          <span className="text-red-500 flex items-center">
                            <AlertTriangle className="w-4 h-4 mr-1" /> Threat
                          </span>
                        ) : (
                          <span className="text-green-500 flex items-center">
                            <X className="w-4 h-4 mr-1" /> Normal
                          </span>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>

          {/* Alerts */}
          <div className="bg-white rounded-lg shadow p-6">
            <div className="flex items-center mb-4">
              <AlertTriangle className="w-6 h-6 text-red-500 mr-2" />
              <h2 className="text-xl font-semibold text-gray-800">Alerts</h2>
            </div>
            <div className="space-y-4 max-h-96 overflow-y-auto">
              {alerts.length > 0 ? (
                alerts.map((alert) => (
                  <div
                    key={alert.id}
                    className="bg-red-50 border border-red-200 rounded-lg p-3 cursor-pointer hover:bg-red-100 transition"
                    onClick={() => setSelectedPacket(alert.packetDetails)}
                  >
                    <div className="flex justify-between items-center mb-1">
                      <span className="font-semibold text-red-700">{alert.type}</span>
                      <span className="text-sm text-gray-500">{new Date(alert.timestamp).toLocaleTimeString()}</span>
                    </div>
                    <p className="text-sm text-gray-600">Source IP: {alert.source}</p>
                  </div>
                ))
              ) : (
                <p className="text-center text-gray-500 py-4">No alerts yet</p>
              )}
            </div>
          </div>
        </div>
      </main>

      {/* Packet Details Modal */}
      {selectedPacket && (
        <PacketDetailsModal
          packet={selectedPacket}
          onClose={() => setSelectedPacket(null)}
        />
      )}
    </div>
  );
}

export default App;